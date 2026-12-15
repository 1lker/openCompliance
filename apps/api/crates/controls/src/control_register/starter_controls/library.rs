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
mod tests {
    use super::*;
    use crate::framework_packs::format;

    /// Mappable requirements of a pack and how many of them the library covers.
    fn coverage(library: &Library, pack: &ValidPack, prefix: &str) -> (usize, usize) {
        let mappable: HashSet<&str> = pack
            .mappable()
            .into_iter()
            .filter(|identifier| identifier.starts_with(prefix))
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
        assert_eq!(Ok(&library), loaded().as_ref());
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

    /// Control, framework and requirement of a mapping a starter control must not have: the
    /// control's own text, or the policy it asks for, does not meet what the requirement asks
    /// of its maker, importer, distributor or deployer, so the requirement stays a visible gap.
    const TEXT_DOES_NOT_MEET: [(&str, &str, &str); 33] = [
        (
            "logging-and-monitoring-policy",
            "eu-ai-act",
            "ART-12(1)-(2)",
        ),
        ("supplier-security-policy", "eu-ai-act", "ART-23(1)"),
        ("supplier-security-policy", "eu-ai-act", "ART-24(1)"),
        ("data-protection-policy", "eu-ai-act", "ART-27(3)"),
        ("external-contacts", "eu-ai-act", "ART-27(3)"),
        ("change-management-policy", "eu-ai-act", "ART-17(1)(a)"),
        ("roles-and-responsibilities", "eu-ai-act", "ART-26(2)"),
        ("supplier-security-policy", "eu-cra", "ANNEX-I.P2.1"),
        ("risk-management-policy", "eu-cra", "ART-13(4)"),
        ("risk-management-policy", "eu-cra", "ANNEX-VII.3"),
        ("change-management-policy", "eu-cra", "ART-13(14)"),
        ("change-management-policy", "eu-cra", "ANNEX-I.P2.7"),
        ("secure-development", "eu-cra", "ART-13(1)"),
        ("supplier-security-policy", "eu-cra", "ART-13(6)"),
        ("vulnerability-management", "eu-cra", "ART-13(6)"),
        ("external-contacts", "eu-cra", "ART-19(3)"),
        ("external-contacts", "eu-cra", "ART-20(3)"),
        ("records-protection", "eu-cra", "ART-23(1)-(2)"),
        ("customer-communication", "eu-cra", "ANNEX-I.P2.8"),
        ("privileged-access", "uk-cyber-essentials", "CE-1.3"),
        ("remote-working", "uk-cyber-essentials", "CE-1.7"),
        ("external-contacts", "eu-ai-act", "ART-52(1)"),
        ("security-testing", "eu-ai-act", "ART-17(1)(d)"),
        ("incident-response", "eu-ai-act", "ART-20(1)"),
        ("vulnerability-management", "eu-cra", "ART-13(7)"),
        ("vulnerability-management", "eu-cra", "ART-13(8)"),
        ("customer-communication", "eu-cra", "ART-13(19)"),
        ("customer-communication", "eu-cra", "ANNEX-II.7"),
        ("customer-communication", "eu-cra", "ANNEX-I.P2.4"),
        ("customer-communication", "eu-cra", "ANNEX-I.P2.5"),
        ("vulnerability-management", "uk-cyber-essentials", "CE-3.1"),
        ("vulnerability-management", "uk-cyber-essentials", "CE-3.2"),
        ("access-control-rules", "eu-nis2", "ART-21(2)(j)"),
    ];

    #[test]
    fn a_control_does_not_stand_in_for_a_duty_its_own_text_does_not_meet() {
        let library = parse(SHIPPED).unwrap();
        for (control, framework, code) in TEXT_DOES_NOT_MEET {
            let entry = library
                .entries
                .iter()
                .find(|entry| entry.id == control)
                .unwrap_or_else(|| panic!("{control} is not in the library"));
            let pack = catalogue::all()
                .iter()
                .find(|pack| pack.file.framework == framework)
                .unwrap_or_else(|| panic!("{framework} is not shipped"));
            // A code the pack does not have would make the check below mean nothing.
            assert!(
                pack.file
                    .requirements
                    .iter()
                    .any(|requirement| requirement.identifier == code),
                "{framework} has no {code}"
            );
            assert!(
                !entry
                    .codes(&pack.file.framework, &pack.file.edition)
                    .iter()
                    .any(|mapped| mapped.as_str() == code),
                "{control} maps {framework} {code}"
            );
            // Nor does the pack list the requirement as one that asks for the control's policy.
            let asks_for_the_policy =
                catalogue::required_policies(&pack.file.framework, &pack.file.edition)
                    .iter()
                    .filter(|item| item.starter_control == control)
                    .any(|item| item.requirements.iter().any(|listed| listed == code));
            assert!(
                !asks_for_the_policy,
                "{framework} lists {code} under the policy of {control}"
            );
        }
    }

    /// How many requirements a control of the library meets in each new pack, out of those a
    /// control can map to. The rest are the gaps the pull request lists.
    #[test]
    fn the_new_packs_leave_the_requirements_no_control_meets_without_one() {
        let library = parse(SHIPPED).unwrap();
        let read: Vec<(&str, usize, usize)> = [
            "eu-nis2",
            "eu-dora",
            "eu-ai-act",
            "eu-cra",
            "uk-gdpr",
            "uk-cyber-essentials",
        ]
        .into_iter()
        .map(|framework| {
            let pack = catalogue::all()
                .iter()
                .find(|pack| pack.file.framework == framework)
                .unwrap();
            let (covered, total) = coverage(&library, pack, "");
            (framework, covered, total)
        })
        .collect();
        assert_eq!(
            read,
            [
                ("eu-nis2", 257, 258),
                ("eu-dora", 161, 174),
                ("eu-ai-act", 173, 178),
                ("eu-cra", 115, 116),
                ("uk-gdpr", 56, 60),
                ("uk-cyber-essentials", 39, 40),
            ]
        );
        // Only requirements that bind regulators, authorities, external assessors, or state
        // statutory transitional rules / definitions remain without a starter control.
        let expected_unmapped: [(&str, &[&str]); 6] = [
            ("eu-nis2", &["ART-24"]),
            (
                "eu-dora",
                &[
                    "RTS-1190-ART-2",
                    "RTS-1190-ART-14",
                    "RTS-1190-ART-16",
                    "DORA-ART-31(4)",
                    "DORA-ART-31(11)",
                    "DORA-ART-35",
                    "DORA-ART-37-39",
                    "DORA-ART-43",
                    "RTS-295-ART-1",
                    "RTS-295-ART-2",
                    "RTS-295-ART-3",
                    "RTS-295-ART-4",
                    "RTS-295-ART-5",
                ],
            ),
            (
                "eu-ai-act",
                &[
                    "ART-78(1)",
                    "ART-111(1)",
                    "ART-111(2)",
                    "ART-111(3)",
                    "ART-111(4)",
                ],
            ),
            ("eu-cra", &["ART-63(1)"]),
            ("uk-gdpr", &["ART-23", "ART-45C", "ART-84A", "ART-84D"]),
            ("uk-cyber-essentials", &["CEP-PRE"]),
        ];
        for (framework, expected_gaps) in expected_unmapped {
            let pack = catalogue::all()
                .iter()
                .find(|pack| pack.file.framework == framework)
                .unwrap();
            let covered: HashSet<&str> = library
                .entries
                .iter()
                .flat_map(|entry| entry.codes(&pack.file.framework, &pack.file.edition))
                .map(String::as_str)
                .collect();
            let mut unmapped: Vec<&str> = pack
                .mappable()
                .into_iter()
                .filter(|code| !covered.contains(code))
                .collect();
            unmapped.sort_unstable();
            let mut want: Vec<&str> = expected_gaps.to_vec();
            want.sort_unstable();
            assert_eq!(unmapped, want, "{framework} unmapped requirements");
        }
    }

    #[test]
    fn cra_importer_and_distributor_pre_market_duties_stay_in_separate_controls() {
        let library = parse(SHIPPED).unwrap();
        let importer_pre_market = ["ART-19(1)-(2)", "ART-19(3)", "ART-19(4)"];
        let distributor_pre_market = ["ART-20(1)-(2)", "ART-20(3)"];

        let importer = library
            .entry("product-importer-checks")
            .expect("product-importer-checks entry");
        let importer_codes = importer.codes("eu-cra", "2024-2847");
        for code in importer_pre_market {
            assert!(importer_codes.iter().any(|c| c == code), "missing {code}");
        }
        assert!(
            !importer_codes.iter().any(|c| c.starts_with("ART-20")),
            "importer control must not map distributor duties: {importer_codes:?}"
        );

        let distributor = library
            .entry("product-distributor-checks")
            .expect("product-distributor-checks entry");
        let distributor_codes = distributor.codes("eu-cra", "2024-2847");
        for code in distributor_pre_market {
            assert!(
                distributor_codes.iter().any(|c| c == code),
                "missing {code}"
            );
        }
        assert!(
            !distributor_codes.iter().any(|c| c.starts_with("ART-19")),
            "distributor control must not map importer duties: {distributor_codes:?}"
        );

        for entry in &library.entries {
            let codes = entry.codes("eu-cra", "2024-2847");
            let has_importer = importer_pre_market
                .iter()
                .any(|req| codes.iter().any(|c| c == req));
            let has_distributor = distributor_pre_market
                .iter()
                .any(|req| codes.iter().any(|c| c == req));
            assert!(
                !(has_importer && has_distributor),
                "{} conflates CRA importer (ART-19(1)-(4)) and distributor (ART-20(1)-(3)) pre-market duties",
                entry.id
            );
        }
    }

    #[test]
    fn tlpt_tester_qualification_maps_dora_art_26_and_27_tester_rules() {
        let library = parse(SHIPPED).unwrap();
        let tester = library
            .entry("tlpt-tester-qualification-and-independence")
            .expect("tlpt-tester-qualification-and-independence entry");
        let codes = tester.codes("eu-dora", "2022-2554-l2-2024-2025");
        for expected in [
            "DORA-ART-26",
            "DORA-ART-27",
            "RTS-1190-ART-7",
            "RTS-1190-ART-15",
        ] {
            assert!(
                codes.iter().any(|c| c == expected),
                "tlpt-tester-qualification-and-independence missing {expected}"
            );
        }
        for sibling in [
            "tlpt-governance-and-risk-management",
            "tlpt-execution-closure-and-remediation",
        ] {
            let entry = library.entry(sibling).expect("TLPT sibling entry");
            assert!(
                entry
                    .codes("eu-dora", "2022-2554-l2-2024-2025")
                    .iter()
                    .any(|c| c == "DORA-ART-26"),
                "{sibling} must keep DORA-ART-26"
            );
        }
    }

    #[test]
    fn eu_ai_act_separates_exempt_gpai_and_ar_duties_and_co_maps_art_6_4() {
        let library = parse(SHIPPED).unwrap();
        let edition = "2024-1689-2026-07-27";

        // ART-6(4) requires both pre-release derogation documentation and ART-49(2) EU database
        // registration, so both controls must carry it.
        for control in ["ai-risk-classification", "ai-database-registration"] {
            let entry = library.entry(control).expect("AI Act control");
            assert!(
                entry
                    .codes("eu-ai-act", edition)
                    .iter()
                    .any(|c| c == "ART-6(4)"),
                "{control} must map ART-6(4)"
            );
        }
        assert!(
            library
                .entry("ai-database-registration")
                .unwrap()
                .codes("eu-ai-act", edition)
                .iter()
                .any(|c| c == "ART-49(2)")
        );

        // Art. 53(2) exempts non-systemic-risk open-source GPAI models from (a) and (b) but never
        // from (c) or (d), so no single control may bundle both.
        let gpai_docs = library
            .entry("gpai-model-documentation")
            .expect("gpai-model-documentation entry");
        let gpai_docs_codes = gpai_docs.codes("eu-ai-act", edition);
        assert!(gpai_docs_codes.iter().any(|c| c == "ART-53(1)(a)"));
        assert!(gpai_docs_codes.iter().any(|c| c == "ART-53(1)(b)"));
        let gpai_summary = library
            .entry("gpai-training-content-summary")
            .expect("gpai-training-content-summary entry");
        assert!(
            gpai_summary
                .codes("eu-ai-act", edition)
                .iter()
                .any(|c| c == "ART-53(1)(d)")
        );

        // Art. 22 (high-risk AI) and Art. 54 (GPAI, with Art. 54(6) open-source exemption and
        // Art. 54(5) AI Office termination) must stay in separate controls.
        let hr_ar = library
            .entry("high-risk-ai-authorised-representative")
            .expect("high-risk-ai-authorised-representative entry");
        for code in ["ART-22(1)-(2)", "ART-22(3)", "ART-22(4)"] {
            assert!(
                hr_ar.codes("eu-ai-act", edition).iter().any(|c| c == code),
                "high-risk-ai-authorised-representative missing {code}"
            );
        }
        let gpai_ar = library
            .entry("gpai-authorised-representative")
            .expect("gpai-authorised-representative entry");
        for code in ["ART-54(1)-(2)", "ART-54(3)-(5)"] {
            assert!(
                gpai_ar
                    .codes("eu-ai-act", edition)
                    .iter()
                    .any(|c| c == code),
                "gpai-authorised-representative missing {code}"
            );
        }

        for entry in &library.entries {
            let codes = entry.codes("eu-ai-act", edition);
            let has_exemptible_gpai = codes.iter().any(|c| {
                c == "ART-53(1)(a)"
                    || c == "ART-53(1)(b)"
                    || c.starts_with("ANNEX-XI")
                    || c.starts_with("ANNEX-XII")
            });
            let has_mandatory_gpai = codes
                .iter()
                .any(|c| c == "ART-53(1)(c)" || c == "ART-53(1)(d)");
            assert!(
                !(has_exemptible_gpai && has_mandatory_gpai),
                "{} bundles Art. 53(2)-exemptible GPAI docs with mandatory Art. 53(1)(c)/(d)",
                entry.id
            );
            let has_art_22 = codes.iter().any(|c| c.starts_with("ART-22"));
            let has_art_54 = codes.iter().any(|c| c.starts_with("ART-54"));
            assert!(
                !(has_art_22 && has_art_54),
                "{} conflates high-risk Art. 22 and GPAI Art. 54 authorised-representative duties",
                entry.id
            );
        }
    }

    /// A control is mapped to a requirement only where its objective does what the requirement
    /// asks; a requirement no control fits stays a visible gap. A new link changes this pin.
    #[test]
    fn the_turkish_and_australian_packs_keep_their_reviewed_links_and_gaps() {
        let library = parse(SHIPPED).unwrap();
        for (framework, edition, covered, total, links) in [
            ("tr-kvkk", "6698-2024", 58, 61, 83),
            ("tr-big-rehberi", "1.1-2026-03", 646, 661, 799),
            ("au-essential-eight", "2023-11-ism-2026.09.4", 126, 126, 145),
        ] {
            let pack = catalogue::find(framework, edition).unwrap();
            let linked: usize = library
                .entries
                .iter()
                .map(|entry| entry.codes(framework, edition).len())
                .sum();
            assert_eq!(
                (coverage(&library, pack, ""), linked),
                ((covered, total), links),
                "{framework}"
            );
        }
        let kvkk = catalogue::find("tr-kvkk", "6698-2024").unwrap();
        let kvkk_covered: HashSet<&str> = library
            .entries
            .iter()
            .flat_map(|entry| entry.codes("tr-kvkk", "6698-2024"))
            .map(String::as_str)
            .collect();
        let mut kvkk_unmapped: Vec<&str> = kvkk
            .mappable()
            .into_iter()
            .filter(|code| !kvkk_covered.contains(code))
            .collect();
        kvkk_unmapped.sort_unstable();
        assert_eq!(
            kvkk_unmapped,
            ["AYD-5-F", "MADDE-11-GH", "MADDE-14"],
            "tr-kvkk unmapped requirements"
        );
        let tr_big = catalogue::find("tr-big-rehberi", "1.1-2026-03").unwrap();
        let tr_big_covered: HashSet<&str> = library
            .entries
            .iter()
            .flat_map(|entry| entry.codes("tr-big-rehberi", "1.1-2026-03"))
            .map(String::as_str)
            .collect();
        let mut tr_big_unmapped: Vec<&str> = tr_big
            .mappable()
            .into_iter()
            .filter(|code| !tr_big_covered.contains(code))
            .collect();
        tr_big_unmapped.sort_unstable();
        assert_eq!(
            tr_big_unmapped,
            [
                "3.1.2.7",
                "3.2.11.10",
                "3.2.6.3",
                "3.3.1.10",
                "3.3.1.13",
                "3.5.2.3",
                "3.6.1.4",
                "3.6.2.2",
                "4.1.1.2",
                "4.1.1.3",
                "4.1.1.5",
                "4.1.4.3",
                "4.1.5.4",
                "4.5.1.1",
                "5.1.3.9",
            ],
            "tr-big-rehberi unmapped requirements"
        );
        for (entry, code) in [
            ("privacy-notices", "4.1.7.5"),
            ("leavers-and-movers", "5.1.1.18"),
            ("remote-working", "4.5.2.5"),
            ("source-code-access", "3.2.4.7"),
            ("security-in-projects", "3.1.4.13"),
            ("network-security", "4.5.2.11"),
            ("network-security", "5.3.2.5"),
            ("equipment-protection", "3.4.5.4"),
            ("encryption", "4.4.1.4"),
            ("information-transfer", "4.2.1.1"),
            ("cloud-services", "4.3.1.1"),
            ("access-control-rules", "3.1.7.9"),
            ("privileged-access", "5.1.3.9"),
            ("configuration-management", "3.1.2.7"),
            ("information-classification", "4.1.1.9"),
            ("deletion-and-disposal", "4.1.1.2"),
            ("records-protection", "4.1.1.2"),
            ("privacy-by-design", "4.1.5.4"),
        ] {
            let found = library.entries.iter().find(|item| item.id == entry);
            let codes = found.unwrap().codes("tr-big-rehberi", "1.1-2026-03");
            assert!(!codes.iter().any(|c| c == code), "{entry}: {code}");
        }
        let encryption_codes = library
            .entry("encryption")
            .unwrap()
            .codes("tr-big-rehberi", "1.1-2026-03");
        assert!(
            encryption_codes.iter().any(|c| c == "4.1.1.9"),
            "encryption must keep tr-big-rehberi 4.1.1.9"
        );
    }

    #[test]
    fn ai_law_enforcement_biometric_safeguards_matches_statutory_duties() {
        use crate::control_register::evidence_items::shipped;

        let library = parse(SHIPPED).unwrap();
        assert!(
            library.version >= 44,
            "expected starter library version >= 44, got {}",
            library.version
        );
        let evidence = shipped::require_valid().unwrap();
        assert!(
            evidence.version >= 5,
            "expected evidence item set version >= 5, got {}",
            evidence.version
        );

        let entry = library
            .entry("ai-law-enforcement-biometric-safeguards")
            .unwrap();
        let objective = entry.objective.as_str();
        let citations = [
            "Article 5(2)",
            "Article 5(3)",
            "Article 26(10)",
            "Article 27",
        ];
        for citation in citations {
            assert!(objective.contains(citation), "missing {citation}");
        }
        for term in ["granted beforehand", "request", "24 hours", "48 hours"] {
            assert!(objective.contains(term), "objective missing {term}");
        }
        assert!(
            !objective.contains("authorisation within statutory deadlines"),
            "objective must state 24h/48h clocks govern requesting authorisation"
        );

        let item_id = "ai-law-enforcement-biometric-safeguards/authorisation-records";
        let auth = evidence
            .of_entry("ai-law-enforcement-biometric-safeguards")
            .find(|item| item.id == item_id)
            .unwrap()
            .definition();
        let description = auth.description.as_str();
        for citation in citations {
            assert!(description.contains(citation), "missing {citation}");
        }
        for term in ["granted beforehand", "requested", "24 hours", "48 hours"] {
            assert!(
                description.contains(term),
                "authorisation-records missing {term}"
            );
        }
        assert!(
            !description.contains("Pre-use FRIA and EU database registration checks"),
            "authorisation-records must not defer FRIA in urgency"
        );
    }

    #[test]
    fn ian_201_starter_library_gap_closures_keep_their_contracts() {
        let library = parse(SHIPPED).unwrap();
        assert!(
            library.version >= 38,
            "expected starter library version >= 38, got {}",
            library.version
        );
        assert_eq!(library.entries.len(), 175);

        const NEW_ENTRIES: [&str; 35] = [
            "documented-information-control",
            "secrets-management",
            "non-human-identities",
            "oauth-and-shadow-saas-governance",
            "software-supply-chain-integrity",
            "non-code-change-management",
            "tenant-isolation",
            "api-and-ddos-protection",
            "web-application-and-server-hardening",
            "domain-dns-and-certificates",
            "email-domain-and-mail-security",
            "ai-governance-and-acceptable-use",
            "whistleblowing-and-fraud-reporting",
            "key-person-and-break-glass-continuity",
            "authority-and-legal-data-requests",
            "special-category-data-security",
            "data-storage-and-disposal-governance",
            "verbis-registry-and-representative",
            "cross-border-transfer-authority-filings",
            "application-control",
            "office-macro-controls",
            "user-application-hardening",
            "privileged-operating-environments",
            "phishing-resistant-and-customer-mfa",
            "network-access-and-device-hardening",
            "centralised-identity-and-session-controls",
            "virtualisation-and-hypervisor-hardening",
            "video-conferencing-and-messaging-security",
            "os-and-database-server-hardening",
            "iot-and-embedded-device-security",
            "cryptographic-module-and-key-custody",
            "tempest-electromagnetic-security",
            "national-sovereignty-and-localisation",
            "energy-sector-ot-security",
            "telecom-sector-infrastructure-security",
        ];
        for id in NEW_ENTRIES {
            assert!(
                library.entry(id).is_some(),
                "missing IAN-201 starter control {id}"
            );
        }

        let assert_maps = |entry_id: &str, framework: &str, edition: &str, code: &str| {
            let entry = library
                .entry(entry_id)
                .unwrap_or_else(|| panic!("missing starter control {entry_id}"));
            assert!(
                entry.codes(framework, edition).iter().any(|c| c == code),
                "{entry_id} must map {framework}/{edition} {code}"
            );
        };

        assert_maps(
            "documented-information-control",
            "iso-iec-27001",
            "2022",
            "7",
        );
        assert_maps(
            "documented-information-control",
            "aicpa-soc2-security",
            "2017",
            "CC5.3",
        );
        for entry_id in ["lawful-basis", "information-classification"] {
            assert_maps(entry_id, "eu-gdpr", "2016-679", "ART-10");
            assert_maps(entry_id, "uk-gdpr", "2016-679-uk-2026-09-30", "ART-10");
        }
        assert_maps(
            "background-checks",
            "tr-big-rehberi",
            "1.1-2026-03",
            "3.5.1.1",
        );
        assert_maps("acceptable-use", "iso-iec-27001", "2022", "A.7.7");
        assert_maps("endpoint-management", "iso-iec-27001", "2022", "A.7.9");
        assert_maps("vulnerability-management", "iso-iec-27001", "2022", "A.8.8");
        assert_maps(
            "customer-communication",
            "aicpa-soc2-security",
            "2017",
            "CC2.3",
        );
        assert_maps(
            "tenant-isolation",
            "tr-big-rehberi",
            "1.1-2026-03",
            "4.3.1.14",
        );

        for (entry_id, code) in [
            ("web-application-and-server-hardening", "4.1.1.7"),
            ("national-sovereignty-and-localisation", "3.2.7.2"),
        ] {
            assert_maps(entry_id, "tr-big-rehberi", "1.1-2026-03", code);
        }

        for (entry_id, framework, edition, code) in [
            ("background-checks", "eu-gdpr", "2016-679", "ART-10"),
            (
                "background-checks",
                "uk-gdpr",
                "2016-679-uk-2026-09-30",
                "ART-10",
            ),
            ("lawful-basis", "tr-kvkk", "6698-2024", "AYD-5-F"),
            ("privacy-notices", "tr-kvkk", "6698-2024", "AYD-5-F"),
            ("endpoint-management", "iso-iec-27001", "2022", "A.7.7"),
            (
                "coordinated-vulnerability-disclosure",
                "aicpa-soc2-security",
                "2017",
                "CC2.3",
            ),
            (
                "coordinated-vulnerability-disclosure",
                "iso-iec-27001",
                "2022",
                "A.8.8",
            ),
        ] {
            let entry = library
                .entry(entry_id)
                .unwrap_or_else(|| panic!("missing starter control {entry_id}"));
            let codes = entry.codes(framework, edition);
            assert!(
                !codes.iter().any(|c| c == code),
                "{entry_id} must not map {framework}/{edition} {code}"
            );
        }

        let cvd = library
            .entry("coordinated-vulnerability-disclosure")
            .expect("missing starter control coordinated-vulnerability-disclosure");
        assert_eq!(
            cvd.mappings.len(),
            1,
            "coordinated-vulnerability-disclosure must keep EU CRA mappings only"
        );
        assert_eq!(cvd.mappings[0].framework, "eu-cra");

        for (entry_id, code) in [
            ("program-scope-and-context", "4.5.1.1"),
            ("awareness-training", "3.5.2.3"),
            ("privacy-by-design", "4.1.1.3"),
            ("privacy-by-design", "4.1.1.5"),
            ("privacy-by-design", "4.1.1.7"),
            ("privacy-by-design", "4.1.4.3"),
            ("encryption", "4.1.4.3"),
            ("data-leakage-prevention", "4.1.1.5"),
            ("physical-access", "3.6.1.4"),
            ("physical-access", "3.6.2.2"),
            ("network-security", "3.2.11.10"),
            ("outsourced-development", "3.2.6.3"),
            ("endpoint-management", "3.3.1.10"),
            ("endpoint-management", "3.3.1.13"),
            ("oauth-and-shadow-saas-governance", "3.2.7.2"),
        ] {
            let entry = library
                .entry(entry_id)
                .unwrap_or_else(|| panic!("missing starter control {entry_id}"));
            let codes = entry.codes("tr-big-rehberi", "1.1-2026-03");
            assert!(
                !codes.iter().any(|c| c == code),
                "{entry_id} must not map tr-big-rehberi/1.1-2026-03 {code}"
            );
        }

        for entry_id in ["customer-communication", "privacy-notices"] {
            let entry = library
                .entry(entry_id)
                .unwrap_or_else(|| panic!("missing starter control {entry_id}"));
            assert_eq!(
                entry.evidence_type,
                EvidenceType::Record,
                "{entry_id} must have record evidence type"
            );
        }

        let cc1_5_owners: Vec<&str> = library
            .entries
            .iter()
            .filter(|entry| {
                entry
                    .codes("aicpa-soc2-security", "2017")
                    .iter()
                    .any(|code| code == "CC1.5")
            })
            .map(|entry| entry.id.as_str())
            .collect();
        assert_eq!(
            cc1_5_owners,
            ["roles-and-responsibilities"],
            "roles-and-responsibilities must remain the sole starter control mapping CC1.5"
        );

        for (framework, edition, misspelt) in [
            ("tr-kvkk", "6698-2024", "MADDE-999"),
            ("au-essential-eight", "2023-11-ism-2026.09.4", "ISM-9999"),
            ("iso-iec-27001", "2022", "A.99.9"),
        ] {
            let mut broken = library.clone();
            broken.entries[0].mappings = vec![EntryMapping {
                framework: framework.into(),
                edition: edition.into(),
                requirements: vec![misspelt.into()],
            }];
            let problems = validate(broken, catalogue::all())
                .expect_err("misspelt requirement code must fail validation");
            let message = problems.join("; ");
            assert!(
                message.contains(misspelt) && message.contains("is not a mappable requirement"),
                "{framework}/{edition} {misspelt}: {message}"
            );
        }
    }

    #[test]
    fn v37_starter_controls_keep_their_main_text_and_evidence_items() {
        use crate::control_register::evidence_items::{
            EvidenceItemCadence, EvidenceItemNeed, EvidenceItemType, shipped,
        };

        fn digest_fields(parts: &[&str]) -> String {
            let mut bytes = Vec::new();
            for part in parts {
                bytes.extend_from_slice(&(part.len() as u64).to_be_bytes());
                bytes.extend_from_slice(part.as_bytes());
            }
            crate::evidence_store::sha256(&bytes)
        }

        fn evidence_type_str(value: EvidenceType) -> &'static str {
            match value {
                EvidenceType::AutomatedRule => "automated_rule",
                EvidenceType::RecurringManualEvidence => "recurring_manual_evidence",
                EvidenceType::Policy => "policy",
                EvidenceType::Record => "record",
            }
        }

        fn review_interval_str(value: ReviewInterval) -> &'static str {
            match value {
                ReviewInterval::Monthly => "monthly",
                ReviewInterval::Quarterly => "quarterly",
                ReviewInterval::HalfYearly => "half_yearly",
                ReviewInterval::Yearly => "yearly",
            }
        }

        fn item_type_str(value: EvidenceItemType) -> &'static str {
            match value {
                EvidenceItemType::Document => "document",
                EvidenceItemType::Record => "record",
                EvidenceItemType::Recurring => "recurring",
                EvidenceItemType::Automated => "automated",
            }
        }

        fn cadence_str(value: EvidenceItemCadence) -> &'static str {
            match value {
                EvidenceItemCadence::WhenItHappens => "when_it_happens",
                EvidenceItemCadence::KeptCurrent => "kept_current",
                EvidenceItemCadence::Continuous => "continuous",
                EvidenceItemCadence::Periodic => "periodic",
            }
        }

        fn interval_str(value: EvidenceInterval) -> &'static str {
            match value {
                EvidenceInterval::Monthly => "monthly",
                EvidenceInterval::Quarterly => "quarterly",
                EvidenceInterval::HalfYearly => "half_yearly",
                EvidenceInterval::Yearly => "yearly",
            }
        }

        fn need_str(value: EvidenceItemNeed) -> &'static str {
            match value {
                EvidenceItemNeed::Required => "required",
                EvidenceItemNeed::Suggested => "suggested",
            }
        }

        // Fixed digests of all 136 starter controls and their shipped evidence items from library
        // v37 on main (with ai-law-enforcement-biometric-safeguards updated for IAN-539). Any
        // edit to a v37 control's title, objective, scope, review interval, automated rule,
        // non-A7 evidence type, or shipped evidence items fails this check.
        const V37_TEXT_PINS: [(&str, &str, &str); 136] = [
            (
                "program-scope-and-context",
                "4fc83841c63ae7feee8b277961e8cd02438ba690804aae185617167e30f38a6a",
                "fa88242cf9e17aac5321e22a5dd6e0e98d1c982df22abc943a65b4d5bed12985",
            ),
            (
                "leadership-oversight",
                "ba4333b59e046b1fc393f820563191fdb9da7253bc302fbc168c3a48db1f555b",
                "cb701874e159a1344e789f16efe515abc59977000fd14e0101baeeae49ada32d",
            ),
            (
                "risk-assessment",
                "4a9942859d89791a3b948b53f484e579aa2e9b6562fee5eb5dc3feae6ee61369",
                "f1761e7e3a842f7434f5c5f33ceb8e67b1c2ad139d74c48b70e0fbe57878360b",
            ),
            (
                "corrective-action",
                "5fd4fab9cc8db32e0a509a0eb389e9cb0f08f229d784f32181a293328b4d220e",
                "a4b5e43383331cd3a8c0c1c0fc9a68df23ffea47924e59260022fc46e616d771",
            ),
            (
                "internal-audit",
                "47bc1eaee9dd2faae2064d779e0ddbb255cbcd704bc20d0001a68e52a5f55cf1",
                "f738e359dc7cc753e7dd2d4c0ed5e0a19870718c2ff6bacdac5a1825948b6041",
            ),
            (
                "security-policy",
                "4482f4b127e4d90ae7570f3df5df403508ffdac5eab30ba3298befbd4e1e322e",
                "938b24f808a760461833e51b47d493ed6abbe571e4a6c8650184aa560bdf6592",
            ),
            (
                "roles-and-responsibilities",
                "cf6d268c5b5fc9f139c29eae01a993d276a5f9b3251d42e3ce0e29e93d60ac09",
                "a8bd0e0bcd4afc4c097e6e9d6f365a5c86e7d974e9952dd7904644cfca8870f8",
            ),
            (
                "separation-of-duties",
                "e5a98a824b77b1d53975c6020537f663c111f9c72d8f867cb527272543668221",
                "c5aa825f8cabad31f224d0badef856bcf19720e0f5ccffab76acdffc480703f5",
            ),
            (
                "code-of-conduct",
                "40ec941f4f71f14508d10cac1f4339cc13f597127650e71d3ff2d9789adcb592",
                "9d6b95235decc937647a95ab82e976bdc79ffd12af47d984e1ffb8ee874cebd1",
            ),
            (
                "background-checks",
                "68d9d2b391eb7b2c38bb976259572bccb209fd8d0e1ecaf16d96677c691a8185",
                "7d7481f25fefcae8e21e80a9ebc9bfa4de6e9b4cf7da34ed74582c1050d5adac",
            ),
            (
                "confidentiality-terms",
                "7aa50f2e4ee96586189e2d4cb394b8063448753686098049213d439eafa5b45b",
                "614bf8436c35c9bdeba44ccb6f43344e70099132ba5bc205daff4a1c5bdeaf6a",
            ),
            (
                "awareness-training",
                "1d53e66ec69871874bb1f3abf5f6e9f6e24753883f5cd31d5cd56c6fc2721e5c",
                "0ac50c8a5ec25025cf893d57d7ac760a3d60353ff47e041d18c16ba1ec05c81c",
            ),
            (
                "leavers-and-movers",
                "d365b164ed90a7ce8f5f2d3a2f284f7c0b8ac2914d29d5daaf4e6f6bfe112ef0",
                "525517508a5f9864e2fcf53bd01360060035fa7df96033eb5584360fcc517181",
            ),
            (
                "access-control-rules",
                "d302b973cf493ec865360549af4279808ced223bf00ea8e300e778408f94222b",
                "3f7bbd8f93ddef713519fd71fbe12e3b145c1404da899a9cdd3555d0e5764ebb",
            ),
            (
                "access-requests",
                "abbb235a84cffc98b57ac0409936bec15bd119e40121c170e479e37942d08633",
                "3c28a07a144a4318f05312d70f80aa21a796b666c4be23a731d63ed17df42274",
            ),
            (
                "access-review",
                "a99fae6c1e5015f36bc6aa360a231de767e018be5006a1600caff0d96f0784b1",
                "fe8f18870d87504ccf2bb883f485ecf53cfeb6076fbf32a9b54664a7e6d043ed",
            ),
            (
                "privileged-access",
                "fea4b7ef6f933ad6ce770cd6662791fae53f462790d8ce42e6850c071ed0a3a4",
                "eeefddbf077e8d0cd9d87feebf6912ae70a450b8d5e435c51aa3829e038402d3",
            ),
            (
                "admin-two-step-verification",
                "463cb7e63f2f449e72443bb12e22c9e7f234f69addf52916d66c614ce44414be",
                "6831ef9691a8e6c15e045693d9eaf06a16f2216cfa69bce75bb094c8350415c5",
            ),
            (
                "authentication-standard",
                "9fa6a430b1cb6975a0d9c157ffb37f8812d9e219ccadcd7466c26a5aa1d0030b",
                "9788f5f1a05bc6b30c472a0d2ac6d0b81fb661257d2e74aac017f6e26260de1d",
            ),
            (
                "source-code-access",
                "3ff340d702ec41a72c67c34763f36a7dd58d5a2e4d81bd6959964c8aad8b2400",
                "a7b3836b315fd25d6e0b6e971d16da329eee811b9d376a3d4793f9cb9a681c11",
            ),
            (
                "change-approval",
                "10dc686ebe36716dbcb507d020facc63939cb1ed002b2830999d3deee41072ef",
                "c981da9f0fb446ec0fff3d1c6b91d72e77a5955efee58fe02d7c4976a7a9feaf",
            ),
            (
                "secure-development",
                "5828ba040e6192eee0e3707bfc6039ca65f27e3bf17de46040d8693a1e04deb0",
                "88f12822b138870561416ac35f4f12b98542a464d1af2db398999e220043aac1",
            ),
            (
                "security-testing",
                "11a09125703a69e38fffc391baf3dd8af455740d998b4cf6b0789a8b32744032",
                "f271a2ea81849f91946fd7437230c052b7280239d8c836c6eff280418d8eb539",
            ),
            (
                "environment-separation",
                "93520a9564fd3b983e40eee2563e084c6b79cc5967404072037be5e1ff578148",
                "f0ffe38bfd29163ef3e32b822c66352495f5c1912b4d8ec6b778c266f11d2333",
            ),
            (
                "outsourced-development",
                "9d260999faa411c64304c0951bbdb05cd8e048dc97b0bd6b0bf36810b5bb65c8",
                "c383ebccaff7e0acdef4e65ebd61cd18c47ae17ba2470fe2d7fe09b9a1fd02e5",
            ),
            (
                "asset-inventory",
                "b63ffc1cc501b147a3f2a0c12812e6b9613bc0beaeec55ebc80854c129df2d29",
                "33dca19cfa75e806742fb0615eb520adec6e2696e75d8c5160ac564e8185376c",
            ),
            (
                "acceptable-use",
                "bf31755e34e3ad9668d3284973f1ab476336d2418e29b1245a2fe7916a0424bf",
                "fbf04aa5f3bbb4d15faf6eebadf06dc762e85683a5ace6dc79d49c5a003f31b7",
            ),
            (
                "endpoint-management",
                "9868072d017b9532464a0ee43010139963ae63f3f3fc46b0f1a79bb144922857",
                "54affe6cae6a841e88062c4aa617cd4705591fea2944d65bbb68cb1859ab6437",
            ),
            (
                "remote-working",
                "f83c23375e2cb692750534f8958cb6414a9d91abb91fae0114673a6539a2b3a9",
                "12eb81a14be56e96c042b27b2c881b6086db6e74fdc7ce29d055c4ba8448e8fa",
            ),
            (
                "malware-protection",
                "4d7ffc47316b6523546cd9e3a890c87220adccf7dbb543cdd9c96cc097e43b62",
                "a2c851d314fe2c3206608e267e7633d9601c173e93dba8d2343dd05e3dd3b09b",
            ),
            (
                "vulnerability-management",
                "419cb5f1c9978c6222e8e8224db0641c127207a4d10535c7b5f0bad38160a5da",
                "b94ecd3c39c02f1773c357baebc466a95ad960188394d7f7cd1ac00bd36ccb2b",
            ),
            (
                "configuration-management",
                "8b530f0df5a98a7c15361d49a72f5cd73d6f4a524df4e52e200767ef8707d501",
                "a724044ccafaa80fcb88297669299113c2f41145cfa176435a7e7398a79060b3",
            ),
            (
                "information-classification",
                "8299e9941eca91ca65986b499f49cac9266709669d3d766ff9ff7f5e224a9abf",
                "f959138e4d5b4078d5cef60c445c0c75a68f01e9d9ab211d4f844f323f661e69",
            ),
            (
                "information-transfer",
                "de98b58603b7c9a8420e1b72ac052e5255a3ac3e8136bd2462044578fc1f1a88",
                "c37cd6eaff37ec46fdf4c9e5ee56030818331ce9fb8974a0d9c9b6b197cafaa2",
            ),
            (
                "encryption",
                "8b051b45a4b99483c216276b40bdda75ec8181237e112e8ff53939484706b6e4",
                "f906637e241faf73f8cb14e34447440d48800d3f76e070c99f763fb7ef63ddd2",
            ),
            (
                "deletion-and-disposal",
                "a04ec5066cab62346535b7d4b9658c6cf5c43795d5abd35a814decb6236a424b",
                "6bcd2c22999bb87bbbe05d0d97d377bde35bc4e26266253912acadd1ee4efac1",
            ),
            (
                "data-leakage-prevention",
                "3ba063de137120eae7efacde393b72f6b8aed2ba48583c33491db65ecdfc8b3d",
                "c0648968820961a2e637639959ebe5218d4e9025abd77e8ab10e37073bbd4bb7",
            ),
            (
                "backups",
                "aedfa58675e850c923d01b481164ba729ff388584f641d74a5afaa9c925edd04",
                "6d01239fbe97d75fe12286c76d3c0fb186061990ce5f56fb3d48861263b3a2ab",
            ),
            (
                "capacity-and-redundancy",
                "93481c9f62508fefc5aa43bcc19aa0ed19be7a9602fae0599dd4b48005997781",
                "b22b980a3ae3b8512fd4d7b3d0502c00ad69c3e5f59bcfa4731111fcef7fe072",
            ),
            (
                "logging-and-monitoring",
                "6c9f16324b9fc7d307c2c90c7a7d1a474f2c2b4be67601822ca38aa658ef2a56",
                "424dedaae97c6eba78e466521bb29964bdb988ceb1b65a419649a819a8890a9c",
            ),
            (
                "network-security",
                "01f1ac1e72d1b90f4f9e3beddd7d82c16d3fe5f904f08ee5bb8341940897e0b1",
                "1e415f82d3304b99b62c2fe6def526681e3d7352f8f75cd224c78e4cbf22de2f",
            ),
            (
                "cloud-services",
                "68542fb735323a20dac7d25396b9b414a953f2ba8c8dea8d2fc208ad04043874",
                "450c721e1b210889709e5211ac375fc518f76f2383db0f7c505a51c28bfe6f8e",
            ),
            (
                "supplier-security",
                "ccfcdd36bd818dfe94801268370059e5bbb701bcde220daf1e5fcd98424c0af1",
                "65a8b54c3f8f7f0885b88b23d03600dad95fa1a9ecf8416c2355616db2ba0858",
            ),
            (
                "incident-response",
                "9c1b293e75b5b6e057dafcc5786216129cc21f665417a88a98f5ad90e4e56479",
                "4d36e675b02c19538c1a1c556ae261fb2ac27b25f9c4b49bac505d1d954fe1af",
            ),
            (
                "incident-review",
                "8d297c80357e896adebe32c144f48cfceaedde001477545498cd04c6993a4be5",
                "b64eb026573ab84d74489e3dd8c103a142b18ba1c801a72e9df183fa046617aa",
            ),
            (
                "business-continuity",
                "74bbf82cea877238703d88af476b27368edfad0c6132e32bd56dd9c196c07dce",
                "ff74808900dd29d8f9fd4c6dfbf75f9f907851f202eddf47498f4041029c82ed",
            ),
            (
                "legal-requirements",
                "ac687335c9925036d56e71f7b0e70b2b1b13890a678d636263c60bc031e318b1",
                "ab0f7935901587a7e21a776bcf839e75c5dfd9e7b9edde3224fb894a6c746d13",
            ),
            (
                "records-protection",
                "4660a6d539e67e73ccc188577d59ab241b13824ef6e8c415d5f56adc48758c61",
                "ad60a480966fffba6aafa5dba844b80ef621fb0841d861e5551307603fea71f2",
            ),
            (
                "external-contacts",
                "ddb10e06bea396f6aeb7b039f08ccd83c82dfb55add470b455d236ae516bf2fd",
                "2d097d8411656cff706840cc17da3ed1cc0da9ccd63a92cafe7fd1e473e9558e",
            ),
            (
                "threat-intelligence",
                "ab841ca3cb08dc2b0cef23ebf83bd2cd932ec432bc6f3c381353d078070ae4a8",
                "d4220265a0c965da5f34feda1957aaf259de8663fbd8073c1430689fc5b1bea9",
            ),
            (
                "security-in-projects",
                "87bdcaf842364765f5e0e61cc8cb95128ba9d515facffe55fd5404622d447b0d",
                "d6b742207dcd24481ef4fb9c74b26dbf2d734e007aa5c9dd0a05ad26f62d0990",
            ),
            (
                "physical-access",
                "7d7cb2376bf2c508180d46edb5ce268af838ce1ef3cf683fda2adbc7186b4dde",
                "29cbef6ae3047b9e772648df84586f40259f3215beb5ba5af4393cdef1a22f4e",
            ),
            (
                "equipment-protection",
                "36449aaf189faa43a6295e72f8f227d7045eb2a38c547a9d9015f13af0a2552a",
                "b57f14e0868c12d041d913ed0cb15125e1b8a2878d10a8321aa920457e6fa4eb",
            ),
            (
                "customer-communication",
                "c3d17bba6fe55b3fb8c461fd7e8e2a07cc0dba94b06a1f11a5d085a38888732d",
                "75d042a7aa60742fed802ff95bcdae96a0cec84970d816e1f9c33f16cb8e0a80",
            ),
            (
                "processing-records",
                "0672e0112c9cfeb9cb328fc60c9718c4a8d4522af59b02cedf6b59e3d1f8d56b",
                "4500b5d143a979ec741a3b9c4fddcb7f69ade25400baa8508f93d3acc5e4cd3f",
            ),
            (
                "lawful-basis",
                "c3b6865b3e6b5e3de5864a0674d58b4b265421168c98bc39eaa0e9e612c69d71",
                "154727ef1195f5cb97dad13046514a10a0149b546fc88d99d99229db13570f95",
            ),
            (
                "privacy-notices",
                "098936d4d92a72bbc10ee0c71e6a916497758a9f90c4702ab6c062a5135a567c",
                "5fb229d44a7ea3f78a3c7159d666e4dd1ddd648969261f0eb06c3b3737465aa6",
            ),
            (
                "data-subject-requests",
                "74e3b260f7b60c1cdcd7aebc13706b8c2d0dd9ed7797b0a3c4978f2b99f3d366",
                "6eef695c10718aba5471d1f00e92e6374b81ae88ae0b15ab0de1c08c72493b60",
            ),
            (
                "automated-decisions",
                "843a5ee0e7d1ac121dc89e01936300995e01daedd4d5b9fe842254739e493b91",
                "cb69b08163289acf076dfc081a9ce86e5ed84ca24cb845e152aa9ef37a3c8af2",
            ),
            (
                "privacy-by-design",
                "e8b7b79f74a0ae7581fd5874369a9f3fa4e109ab6bfbf1bbf6f9615ec056fa88",
                "9301745e77cb934a810961d99d93a00cc8b95d2a9398341056bed715210974ec",
            ),
            (
                "impact-assessments",
                "2a7523a73ce32760e5fee9c37ab981a657a2bbea8200f6ed52b7fcd6a96476c7",
                "6ac2d4ce1957f09b5eb4535114b9c4c6ac407d666c213e0114dbb1679f0c4fc8",
            ),
            (
                "processing-arrangements",
                "17a54c4de854d04f297c8828f4391ce75595ead2116ba4a37e122f80bdbd06d4",
                "9b18e7c1eda24929e30bba248ce773e9588dd28272627ddfc20faf133938107f",
            ),
            (
                "data-protection-officer",
                "959cacecfd185850bcf5e26b23bb5939ed0abf5c786b73c9297a9c7ba66e65cd",
                "2491b901b698b32ddb9f78bcb074de8c6839abaeca94e3a09c2b7687b580b142",
            ),
            (
                "breach-notification",
                "ec0c577bcc0ab0722a76e59aab76b45f9d5d671d1c4dabd8ef9cd58b9e2b192d",
                "72cc6d536d6c19f1243e24bfc1951ce6539ce234a55626b16f86c8c5ec32e8c4",
            ),
            (
                "international-transfers",
                "ea903da87a3593b42c033120241ee301087c37280139415c36c3f14d620bcdec",
                "e1da269ac25ac9b3c6f1221ca522172e94e85da1929fab6ea44514d849df7c37",
            ),
            (
                "privacy-accountability",
                "0724c9f11efbd5c78215a6a97c6239ea64fff34d6f742e43b42f77209c72e125",
                "931716fb564376ed41518bc77deabba2b73db327e8d3499d37f4c37832327dec",
            ),
            (
                "risk-management-policy",
                "981b83113f5fc02db1d4d877477fd697bafa82b91a0aa51cab1115292a743eb5",
                "e5b1fa609a3d1381518fdc96dfef039481076386d3871c8a9558b6e4ace8a664",
            ),
            (
                "backup-policy",
                "1c4e67c57f77ee9b5c3747c33f4cca26df5bdc7bf98c2d90741eec850a7dcf7d",
                "8c37da23803d5373f774094e20fb454080227bf2789fa24accfe21566cf27cba",
            ),
            (
                "change-management-policy",
                "0c7e8d859d8c6df1d641dafeb4801f299efe067d974c0ce322c57f68d1909e34",
                "2de3d5115a9c008c6fbf06a947dc57d2f9e79934b9eece1af6f64fb8b6e787b4",
            ),
            (
                "logging-and-monitoring-policy",
                "8afb5001834aa474d31e23183e38d02f4053db5aac822cf046a68a92f06b04e0",
                "be944327f41bf349e85012feec72e25b82d34ac04fae9203411d12be43c5e806",
            ),
            (
                "business-continuity-policy",
                "3afb85781cbd3ea8c49255cd741614114303ec8094409f9926a7bb6b86c9797e",
                "c9af45846f2d525d89355844ba36342a30386eac23ee05b15b0d29bda7e0d0a3",
            ),
            (
                "supplier-security-policy",
                "1d9dd7d5587281d8f8e837cdb3c6a31cb706982e3e8fa2249c73689ed1c1f1b0",
                "6ba94d39738ed56ac7ba1d1ecf6dae16aca3ed678479ed6daa54ba09c8f8ecf4",
            ),
            (
                "data-protection-policy",
                "1333529acfabf934d65ed8e45802bdd0cce7a4fd8f14f3643cd97a5d26d251d4",
                "88dc1bc1f9b464012ccac9e224fed5ea75439a35fd46eb92f1f333be62f6d85a",
            ),
            (
                "regulatory-entity-registration",
                "747c754d4fbbffa578aee0331561fb94973495b3610537cfae97f1329ecbe191",
                "99eb382e3242324eb1918bd49556f396e094f4ba29a213757700960744c51903",
            ),
            (
                "union-representative-designation",
                "d236ca9e9f47499883f4b9d28fff8aef71bbcb1dada9d8c51f3e3a7ef6d79010",
                "b40748de2fc02a1bc1c749b323f57a1aac60b720041b337a2919fafaef46ce42",
            ),
            (
                "domain-registration-data",
                "843fd99f7922cddec9066cb423958e022105f3980338203b26507011c542e9dd",
                "9bbc75eff5f0559c244139310f1f3a937104b240d7ba1e04f8ab50bd1cdf77ce",
            ),
            (
                "control-applicability-rationale",
                "7ecf3a0244ea7aa20056f4c0b5d97f3f6bcfb0f90a161553ee5413370c559f69",
                "3ebdba6896af43e6e312c7339d53e9c47fcceaca8f83df7855103bad4b8d9875",
            ),
            (
                "supplier-directory",
                "209f60daff6a67c9375fd350f75602992576c00bb585115483977a52915b5cd0",
                "9f08f366550c2e99aadbdd31021db2b66cd1237b12a3c295e3a6b2803db5fac6",
            ),
            (
                "major-incident-cost-and-loss-reporting",
                "af3687f365ddbe5ad13f43f471607cf0022c3a2b5c76ff02ffa371bbacedfff6",
                "916fc147dd240e40820595fd863b643a93776a51d399a2c1b58281d68dade9d3",
            ),
            (
                "ict-risk-profile-and-proportionality",
                "e930d9df8b38fffe810a629b5b5327bf766ce02f92c759a3a5476d1b7f138622",
                "fc09002858ecd3ea28e5274ac0dba7821256b0a2618836e2cf134f0812f47f9a",
            ),
            (
                "ict-risk-framework-review-report",
                "bf8f22f3fbd74b3d614833155c875e959c097fa063d782a893f34ce10b4a2c61",
                "676afe5cada0009b7eea3ca2eb656a1296a6bcf357b4dc0ceefb639f3c16cf0f",
            ),
            (
                "tlpt-governance-and-risk-management",
                "f0aa5a68a2d201b6ec2442988240a31766b6556fae9538bf7fac7a09cedc41d0",
                "619b3499cce16ba540558786c720e303e1ebca6b5bbf2ec650ec0a81f44a87fa",
            ),
            (
                "tlpt-tester-qualification-and-independence",
                "1032ffc9ac7c6b69279832f4384428cda0c9413b370cc99c118c115d6097c409",
                "1fdc0f7b058de10df959994c20d470a9938c0c0d00d9dc9140fc1f77325462a5",
            ),
            (
                "tlpt-execution-closure-and-remediation",
                "bf2d7302b064441a077acd195348a6576283728affdd4dc9f9d1c782b5562c7d",
                "fc48c08fdf70ffdc7d6555132c9a09dbeb169d8ecc74209811a2f505fe814405",
            ),
            (
                "ict-third-party-register-of-information",
                "0cb3be72ea2121155eb5222ae4e0d5d0cb2bf0d6d9ec2cb93c57c17268582ebe",
                "8575976e56e3267c6e7097f53cbbfe17803784d100243d13254971d72c5ab483",
            ),
            (
                "group-ict-third-party-governance",
                "a883c42d74179454e1c6c0a72bb68afdf47c4a923d9029ccbed27e2e8ce9e04a",
                "12f17cdc2f32e18b56e541ce1421abde2ea9ab11232425623f7c0601e5cb9c32",
            ),
            (
                "third-party-conflict-of-interest-management",
                "0dd6ba6d195d7be65d137a06195ce19816e19ed855ed22891375323a89e46270",
                "9ff8d53f7ecf8ff55697130c13227672c497cca1042becf9e5c52148d4895f1a",
            ),
            (
                "critical-ict-provider-oversight-follow-up",
                "284f01ee6b32a286c6900aa2aff04c30f8141290d1d260d9fbfef7c3eb4be410",
                "5f359433192895333e663b53d585fea7ad6516279362d40d4a19cced15836a90",
            ),
            (
                "ai-literacy",
                "6cb4e6aea8dd93f05212e3f8f3ff63666e6d93e526ab517af490e23caaae5ca2",
                "aadd675c313f05d24798e6079cc894753ef4dcda89c7dd116a1e3badec67f6a4",
            ),
            (
                "prohibited-ai-screening",
                "c3912900a3fce9d30529986e5204dc7770409efd825d6eef49dacfe8e7f04405",
                "e560fa0869d321129e7186033f8acb088b77a5f2e1849afd75a4118e61e1620b",
            ),
            (
                "ai-law-enforcement-biometric-safeguards",
                "51558b352fedf2b111cbbe92046ef10d1fc3170f8316406d143170c1910beff6",
                "5159b84e1701fdb1cee6eaa6a18e20075ce17030299638101312e5c7cb576bc1",
            ),
            (
                "ai-risk-classification",
                "154dc1f5e8a812e024ff2207869e569bbb788ebe26256d58793ac8c67104ea98",
                "8a87bf4feb1c52d2b614a18930df1431b679cfe8660a14bcdbe1f885f81ab73b",
            ),
            (
                "high-risk-ai-compliance-and-accessibility",
                "982c58a19e611583ec3fb69ac991cb0e0664eeda7c86ece8246e3ee132caf038",
                "9b33836c0049f8cda4dc7eab910ca7842d37b12f82485330a07051b5bd8ee91e",
            ),
            (
                "high-risk-ai-testing-and-validation",
                "05c4e50820cbd45522a722432cc40ab0271c482fe24ecd1e6df29eb99debd483",
                "05635f0febdff0b6e08d20ba8ed1b340860325cdfe4479b83f7bd1ab1b95eb95",
            ),
            (
                "high-risk-ai-data-governance",
                "3257de3ea609868ae7c77e7403d6e14b086b375a11f7fa679ece638015aa7f63",
                "5b7246b1185a9ffde8a68551a717cfea8a958e56a735b7a46414312dbf7f2c9b",
            ),
            (
                "high-risk-ai-technical-documentation",
                "20375ef6427e031c0eab8eb3bec1fe3cf9640fcb0953b2859cacbebeaaf7afc0",
                "98ce25b65d5f02e17fafb6911891da92444cf09375a6cf2657033b99a5ba86ad",
            ),
            (
                "high-risk-ai-automatic-logging",
                "3d88871f67899705fb5b8db14c7691be75384c3c18fab0636d27b63d93c6b717",
                "a8c9d73b5b5a9f14fdb6c15ad069676ec77f6b918e37853cc314debe62388e85",
            ),
            (
                "high-risk-ai-transparency-and-instructions",
                "22f383c75c70aaac9d2373fc4538cb4443b57a4a44185ed36d499ec5c099948b",
                "607daa792c7c2838f65f53595cf19182b8a2c8db8efa862d008939f03428ace9",
            ),
            (
                "high-risk-ai-human-oversight-design",
                "f889b5284316b523f1d3b12cc913426af45503b83e5567325471bf72baf4b956",
                "678080cf765527410d08773e3c0cd301ff0b0fe20fed297f1eeae1499d542c1b",
            ),
            (
                "high-risk-ai-accuracy-robustness-and-security",
                "49bdcb8f7507ea82dc2d69decad111cfad588f2260e1da0bd82f88d45e8bc867",
                "5abc7e2de26f008c51f41706727bf99b704824efd404f2be11e7ffdfd312a6a2",
            ),
            (
                "high-risk-ai-post-market-monitoring",
                "2cbddef46a0db11cb5b10e20f05b7762afe33a07c738cf61bbaa02d28d3a826a",
                "5626711c39a81a787da68c9311af9d8f941d233112103f7946dcbe201d7052de",
            ),
            (
                "high-risk-ai-authorised-representative",
                "e1fee7a98e2c8cc4ea8c76a600e0ae8082516d9161221ce8152c579eb778ad15",
                "b5a0a02a0a11e52cd8d77fa1f07086f7574f6c09ac3262f30707a6dc81f6525a",
            ),
            (
                "gpai-authorised-representative",
                "7ceb757aa77fa49beffc1ef0859bd0e1800d66bc23285d6b187172a46ccad508",
                "d973b58e34d32a353c02107c99989935f995bf2808b831e5ac3b21cc175f45fa",
            ),
            (
                "high-risk-ai-importer-and-distributor-checks",
                "9228862b1cf8fa38f0e698bc8dff77f33dab76ba75054306a6ce190b79736a67",
                "b30fba22ab82a5c319ad034236132d52ffd207ee52e71422d3b5a93e33bac276",
            ),
            (
                "ai-value-chain-roles-and-cooperation",
                "c2c6df5a9f0fd6ec40aa8c02b5717b1d99cd2cec476481eb2ba2b524cf1da801",
                "a17dfc837aff18c24c2bfa875de08a5b0672ef293e89a7f3e527b0cf6937a313",
            ),
            (
                "high-risk-ai-deployer-operations",
                "a7f324a2e7fe5edb29d2c2cafb7faeb35aa7bc2801a72c2c91496219a1d03115",
                "ea38f7838b6dd03a0e25498b710b483acd392e20272e25b419be69826107c098",
            ),
            (
                "ai-fundamental-rights-impact-assessment",
                "64c4cda5985b1efb5b9fe6816aea29e65006577c4b59f9d6ea4d9874fc7d06f5",
                "98152fa29103162d985fa8e94cb18bd7c53e055f8842944e9316d74b135944e3",
            ),
            (
                "high-risk-ai-conformity-and-ce-marking",
                "a878bf5ed63a13bb17653002e70e4f54e3b22d121655cd88a0ef20ec65001363",
                "5e8e89755e27d41246763604ffeb3271855320bbd5bb6b0660b7dd0994c5f385",
            ),
            (
                "ai-database-registration",
                "b5edcedf9a90e5bed04bf5a9784606df3c6a1b4f9aaaba1b363bd02f995fce0d",
                "df7da78da24a219b153358dd9fbbfe75522cb4544fd7898fe930036ee1c24be5",
            ),
            (
                "ai-interaction-and-synthetic-content-transparency",
                "1b66f44524fa8358fed997fd079e5824cc719972002e7235ad59ef637e87a5fd",
                "da8ff9d46f782c9494251b04736a6b5899ca2e671d833a22c870c4b15eff1c98",
            ),
            (
                "gpai-model-documentation",
                "b3dc7328cadfb787a0ada1e2d87c9fdceda6419f6e7b95fd16c5bd1890872e71",
                "dba2cd534cf12c6e58cb63efb7b0e1ee3bbf722a4003a14d5f43d597847e7d8a",
            ),
            (
                "gpai-training-content-summary",
                "65bc8a24969a5924cc00c9d0591aabd6353075d5bbe66bd9a887458fb8b7eade",
                "4781ae4c41b570bace7689c406194fbc50b28ec3950cadbc62bc0e3b4f3c2f56",
            ),
            (
                "gpai-copyright-compliance",
                "1f562747fc0353b3e839200861eb48c02f7bad7baaa0fbc5e27f7359bdc8d17d",
                "80a19e0c41d798c6c928683c91d12b85f71fb9b08f54c0e384daf67978296d64",
            ),
            (
                "gpai-systemic-risk-notification-and-mitigation",
                "bfb694d471480c1605dd14c484352d5b24a21d9d1b4fd6fdc5efdcd2f759c5f8",
                "94a985345dbe45a65f5d9ab8ad4c2d4dcc5ac8bf2c430d0166078c7a1acb208f",
            ),
            (
                "ai-real-world-testing",
                "77a48fb30d950923d3131568c11dfa0034896e6c4303c696b1c016c2703fc05b",
                "f415f90206440ca14b657268f111c430e004253ba9bc6c64678e1826398c0143",
            ),
            (
                "ai-decision-explanations",
                "797c5208df187b9bda58536fbd9fcc61b1fcceca753b1fc9bc7f8240afac7657",
                "c2b9b899b0848d049604525f21860bc06d46aa669d690d479e6a1e7ab375c8ae",
            ),
            (
                "ai-infringement-reporting",
                "24c1d9f0fba2c182722aaa2e385c97c1493ca8569a8b3c94a4e017998e2f81db",
                "ef7a9aff5ed11b113e163b01d067fa7cf91f98264b4284ce481c0594e54fc933",
            ),
            (
                "product-cybersecurity-classification",
                "988b495db440409d7d3185fb7302204f49592fa8be3cf3af6b6cb3141910446f",
                "5a41f8844f9ec5cc44ef8d2309057b40d274bf5a8374b6d6500ffbfd2c4f31df",
            ),
            (
                "product-secure-design-and-defaults",
                "b46c4bbcff6e31608412776eef0f0448ed0ebe3ef336a7054fb213e2453cbd04",
                "fd4e5c28cd5b498a3aa115ced84733d7ec83ab14e83f5d809df09d7504695f33",
            ),
            (
                "product-data-access-and-telemetry",
                "2bc732f836febece556a42fafebdd2a47d340440db9665de6eb3d3ea3f3b24ce",
                "45b92870c291df6e78666daaa276f03b39de69ce5391d3f0ce319443a0711fb2",
            ),
            (
                "product-resilience-and-hardening",
                "b736b1018a3f158e3a09ae572b79c43f5e6fda340dbefebe1e92ea62734e9e8f",
                "3d28eb0e78a75dca3115c2c3a13a5a1a36c55f8099effa25098ce4d7e599d498",
            ),
            (
                "product-sbom-and-components",
                "fcdf10586cc47d362737f596d91ddf7d38caeced153c007c391e5d816fc49505",
                "c83af7807fc1337463c62050749a4452425579a563d5a2bdcf29896f31646fc1",
            ),
            (
                "product-support-and-updates",
                "a7c773cf61bd1d75888f1687df20d300c96227ddbe4639c28cab45e9c080f72e",
                "99d8ae29790d14599518521b15bf9f44ed80bbd664e3939487e4eeed194afaf1",
            ),
            (
                "coordinated-vulnerability-disclosure",
                "215b0342ae2fb4a305a047731f6e12346d67448dd9c6b9451040fcf1fc0e9f00",
                "5a9c22b6f34598750af6689545b24b5b960e689c2bf7532a03cd98080db9f390",
            ),
            (
                "product-user-security-instructions",
                "311f5711df0817a80aeb66cc08942d9e01d16f8f5963740163947f23bafaa103",
                "21ee4a526213715688511a77de092a843c154ff4755bac5e9e46701df56811c6",
            ),
            (
                "product-technical-documentation",
                "8c6d87ba31fbb83cbd93300adaf6820af014d45aa806c3a93a4b6524e2b48a98",
                "35c24dbcd9547bf55492cf91dbfc5749a1d5c6c766bac1a098287691d7f4eccb",
            ),
            (
                "product-conformity-assessment",
                "48b389464b90c80ac4403d1b54099b9a29443507591ee39cb335549a8e10b268",
                "bc5f17b3a5e1b01590b61b14eb3d2cd462638a4b3304a46c6a40a6eb9804f796",
            ),
            (
                "product-eu-doc-and-ce-marking",
                "02ac7c19d8fb087c588fe3bcbbae6f411bc7d5b03f4e02c0a6358949efda0788",
                "acd94e63ae54a47513887f69ec777312bb7c5ed5f28ba14d7c39fe41a1f91aaa",
            ),
            (
                "product-authorised-representative",
                "7111134cf5030066cbdc71b3b81285ecfe189cde5f3443506d744758b057914c",
                "1dfec4ac205dd1125c803ab4b2715b3f7c6deed739e6600f191e8ee819a4e2b5",
            ),
            (
                "product-importer-checks",
                "b8cb678b0cbbeb5d295c9fda631e05d8731fe22c4967ccc89ba50109ab1b5193",
                "99bfae01ce4a1ad551a71b8b0c9289d349e7660a6c625eb16ecc366719448337",
            ),
            (
                "product-distributor-checks",
                "9244a2e270100f408d2fb966777c9dd54011e90ebf830a345194397ea5813ef9",
                "f3cdb165743ba9ef8a511d71eed99c70e9e44b6474d4d2df72b47dd79c584143",
            ),
            (
                "product-traceability-and-modifications",
                "f56a33414fc0b252ee458d525479a06fabfdf02efdf73985d9ec82a8c6b69669",
                "14cd0bc7b217f1523df18424a4b3c7641cb6681101ad6e8ed1a46ffa14ec021f",
            ),
            (
                "data-protection-complaints",
                "5f756c5fd5333b1f21dd0b857d0e8acd7193987b928bcd20cd83c8e0a3bee07a",
                "66b86b43386718d2124c86d6e26fcc693b389848be366f8a3613b9c36ce22c68",
            ),
            (
                "research-archiving-and-statistics-safeguards",
                "9e544da871857b84d2e3c21708d2c34ffe18660bd2009349f56c7afcb4550764",
                "301a8e289ba008377418fec8bda4101952a1e6537b04be6c8ee62e2f8215aa59",
            ),
            (
                "endpoint-software-firewall",
                "fd0c95e8d555189b71c302b4488232383f6132677acbc2ad2abaf6f9a61eed2d",
                "3450e4ca90411ed99cd4d631ded61e616679f8cdd8b4961581ba7ad273dc84a9",
            ),
            (
                "supported-software-lifecycle",
                "493c3885d1e19a7efc7775224a974c741903c6c9078cbc561e3e0c125b4ee4cb",
                "b8ce8c1818d2252755690b5dd179c3aec15d630fca1bcd59b118d2ed35f19827",
            ),
        ];

        let library = parse(SHIPPED).unwrap();
        let evidence = shipped::require_valid().unwrap();

        for (id, expected_entry_digest, expected_evidence_digest) in V37_TEXT_PINS {
            let entry = library
                .entry(id)
                .unwrap_or_else(|| panic!("missing v37 starter control {id}"));
            let v37_evidence_type = match id {
                "customer-communication" | "privacy-notices" => {
                    assert_eq!(
                        entry.evidence_type,
                        EvidenceType::Record,
                        "{id} must keep IAN-201 A7 record evidenceType"
                    );
                    "policy"
                }
                _ => evidence_type_str(entry.evidence_type),
            };
            let entry_digest = digest_fields(&[
                &entry.id,
                &entry.title,
                &entry.objective,
                &entry.scope,
                v37_evidence_type,
                review_interval_str(entry.review_interval),
                entry.automated_rule.as_deref().unwrap_or(""),
            ]);
            assert_eq!(
                entry_digest, expected_entry_digest,
                "v37 starter control {id} changed from main text or metadata"
            );

            let items: Vec<_> = evidence.of_entry(id).collect();
            let defs: Vec<_> = items.iter().map(|item| item.definition()).collect();
            let mut parts = Vec::with_capacity(items.len() * 11);
            for (item, def) in items.iter().zip(&defs) {
                parts.push(item.id.as_str());
                parts.push(item.entry.as_str());
                parts.push(def.name.as_str());
                parts.push(def.description.as_str());
                parts.push(item_type_str(def.item_type));
                parts.push(cadence_str(def.cadence));
                parts.push(def.interval.map_or("", interval_str));
                parts.push(def.providing_role.as_str());
                parts.push(need_str(def.need));
                parts.push(def.required_when.as_deref().unwrap_or(""));
                parts.push(def.rule.as_deref().unwrap_or(""));
            }
            let evidence_digest = digest_fields(&parts);
            assert_eq!(
                evidence_digest, expected_evidence_digest,
                "v37 starter control {id} shipped evidence items changed from main"
            );
        }
    }

    #[test]
    fn the_us_packs_keep_their_reviewed_links_and_gaps() {
        let library = parse(SHIPPED).unwrap();
        // Out-of-scope and non-direct requirements stay unmapped gaps rather than guessed links.
        for (entry, framework, edition, code) in [
            ("data-protection-policy", "ccpa-cpra", "2026", "CCR-7011"),
            (
                "data-protection-policy",
                "nist-sp-800-53",
                "r5-5.2.0",
                "PT-1",
            ),
            ("encryption", "fedramp", "cr26-v33", "CMU-CSO-UVM"),
            ("encryption", "fedramp", "cr26-v33", "CMU-CSO-CMD"),
            ("encryption", "fedramp", "cr26-v33", "KSI-SVC-VCM"),
            ("encryption", "cmmc", "2.0-32cfr170", "SC.L2-3.13.11"),
            ("risk-assessment", "nist-ai-rmf", "1.0", "GOVERN 3.1"),
            (
                "roles-and-responsibilities",
                "cmmc",
                "2.0-32cfr170",
                "AT.L2-3.2.2",
            ),
            (
                "leadership-oversight",
                "cmmc",
                "2.0-32cfr170",
                "CA.L2-3.12.3",
            ),
            (
                "change-management-policy",
                "cmmc",
                "2.0-32cfr170",
                "CM.L2-3.4.8",
            ),
            ("security-policy", "cmmc", "2.0-32cfr170", "AT.L2-3.2.1"),
            ("internal-audit", "nist-sp-800-171", "r3", "03.12.03"),
            ("legal-requirements", "nist-sp-800-171", "r3", "03.14.08"),
            (
                "admin-two-step-verification",
                "fedramp",
                "cr26-v33",
                "KSI-IAM-APM",
            ),
            (
                "information-classification",
                "fedramp",
                "cr26-v33",
                "KSI-MLA-ALA",
            ),
            ("business-continuity", "nist-ai-rmf", "1.0", "MEASURE 2.7"),
            (
                "vulnerability-management",
                "nist-ai-rmf",
                "1.0",
                "MEASURE 2.7",
            ),
            ("security-policy", "nist-sp-800-53", "r5-5.2.0", "PL-1"),
            (
                "supplier-security-policy",
                "nist-sp-800-53",
                "r5-5.2.0",
                "SR-2",
            ),
            (
                "authentication-standard",
                "nist-sp-800-53",
                "r5-5.2.0",
                "AC-7",
            ),
            (
                "logging-and-monitoring",
                "nist-sp-800-53",
                "r5-5.2.0",
                "CA-7",
            ),
            ("information-transfer", "nist-sp-800-53", "r5-5.2.0", "MP-5"),
            (
                "admin-two-step-verification",
                "nist-sp-800-171",
                "r3",
                "03.05.03",
            ),
            (
                "admin-two-step-verification",
                "nist-sp-800-53",
                "r5-5.2.0",
                "IA-2(2)",
            ),
            (
                "change-management-policy",
                "nist-sp-800-53",
                "r5-5.2.0",
                "CM-3",
            ),
            (
                "change-management-policy",
                "nist-sp-800-53",
                "r5-5.2.0",
                "CM-3(2)",
            ),
            (
                "change-management-policy",
                "nist-sp-800-171",
                "r3",
                "03.04.03",
            ),
            (
                "change-management-policy",
                "nist-sp-800-171",
                "r3",
                "03.04.04",
            ),
            ("change-management-policy", "nist-csf", "2.0", "ID.RA-07"),
            (
                "logging-and-monitoring-policy",
                "nist-sp-800-53",
                "r5-5.2.0",
                "AU-11",
            ),
            (
                "logging-and-monitoring-policy",
                "nist-sp-800-171",
                "r3",
                "03.03.01",
            ),
            (
                "logging-and-monitoring-policy",
                "nist-sp-800-171",
                "r3",
                "03.03.03",
            ),
            (
                "logging-and-monitoring-policy",
                "nist-sp-800-171",
                "r3",
                "03.03.05",
            ),
            (
                "logging-and-monitoring-policy",
                "nist-sp-800-171",
                "r3",
                "03.12.03",
            ),
            (
                "logging-and-monitoring-policy",
                "nist-csf",
                "2.0",
                "PR.PS-04",
            ),
            (
                "logging-and-monitoring-policy",
                "nist-csf",
                "2.0",
                "DE.AE-02",
            ),
            (
                "supplier-security-policy",
                "nist-sp-800-171",
                "r3",
                "03.17.02",
            ),
            ("backup-policy", "nist-csf", "2.0", "PR.DS-11"),
            ("remote-working", "nist-csf", "2.0", "PR.DS-02"),
            ("corrective-action", "nist-csf", "2.0", "RS.AN-03"),
            ("code-of-conduct", "nist-sp-800-171", "r3", "03.15.03"),
            ("endpoint-management", "nist-sp-800-53", "r5-5.2.0", "SI-2"),
            ("endpoint-management", "nist-sp-800-171", "r3", "03.14.01"),
            ("acceptable-use", "nist-sp-800-171", "r3", "03.01.10"),
            ("remote-working", "nist-sp-800-171", "r3", "03.01.12"),
            ("records-protection", "nist-sp-800-171", "r3", "03.03.03"),
            (
                "data-leakage-prevention",
                "nist-sp-800-171",
                "r3",
                "03.14.06",
            ),
            (
                "outsourced-development",
                "nist-sp-800-171",
                "r3",
                "03.17.03",
            ),
            (
                "information-classification",
                "nist-sp-800-53",
                "r5-5.2.0",
                "PT-7",
            ),
            ("security-policy", "cmmc", "2.0-32cfr170", "CA.L2-3.12.4"),
            (
                "program-scope-and-context",
                "cmmc",
                "2.0-32cfr170",
                "CA.L2-3.12.4",
            ),
            (
                "supplier-security-policy",
                "cmmc",
                "2.0-32cfr170",
                "RA.L3-3.11.7e",
            ),
            (
                "admin-two-step-verification",
                "cmmc",
                "2.0-32cfr170",
                "IA.L2-3.5.3",
            ),
            (
                "admin-two-step-verification",
                "cmmc",
                "2.0-32cfr170",
                "MA.L2-3.7.5",
            ),
            (
                "change-management-policy",
                "cmmc",
                "2.0-32cfr170",
                "CM.L2-3.4.3",
            ),
            (
                "change-management-policy",
                "cmmc",
                "2.0-32cfr170",
                "CM.L2-3.4.4",
            ),
            (
                "logging-and-monitoring-policy",
                "cmmc",
                "2.0-32cfr170",
                "AU.L2-3.3.1",
            ),
            ("malware-protection", "cmmc", "2.0-32cfr170", "MA.L2-3.7.4"),
            (
                "authentication-standard",
                "cmmc",
                "2.0-32cfr170",
                "MA.L2-3.7.5",
            ),
            ("awareness-training", "cmmc", "2.0-32cfr170", "AT.L2-3.2.2"),
            ("awareness-training", "cmmc", "2.0-32cfr170", "AT.L2-3.2.3"),
            (
                "threat-intelligence",
                "cmmc",
                "2.0-32cfr170",
                "SI.L3-3.14.6e",
            ),
            ("remote-working", "cmmc", "2.0-32cfr170", "AC.L2-3.1.12"),
            (
                "change-management-policy",
                "fedramp",
                "cr26-v33",
                "KSI-CMT-LMC",
            ),
            (
                "logging-and-monitoring-policy",
                "fedramp",
                "cr26-v33",
                "KSI-MLA-RVL",
            ),
            (
                "supplier-security-policy",
                "fedramp",
                "cr26-v33",
                "KSI-SCR-MON",
            ),
            ("backup-policy", "fedramp", "cr26-v33", "KSI-RPL-ABO"),
            ("network-security", "fedramp", "cr26-v33", "KSI-SVC-VCM"),
            ("external-contacts", "fedramp", "cr26-v33", "AFC-CSO-CRA"),
            ("incident-response", "fedramp", "cr26-v33", "IEC-CSO-EFR"),
            (
                "authentication-standard",
                "fedramp",
                "cr26-v33",
                "KSI-IAM-APM",
            ),
            ("access-control-rules", "fedramp", "cr26-v33", "KSI-IAM-JIT"),
            (
                "vulnerability-management",
                "fedramp",
                "cr26-v33",
                "VDR-TFR-PVR",
            ),
            ("security-testing", "fedramp", "cr26-v33", "VDR-CSO-DAC"),
            ("asset-inventory", "fedramp", "cr26-v33", "KSI-PIY-GIV"),
            ("access-review", "fedramp", "cr26-v33", "KSI-IAM-AAM"),
            (
                "configuration-management",
                "fedramp",
                "cr26-v33",
                "KSI-SVC-ACM",
            ),
            ("encryption", "fedramp", "cr26-v33", "KSI-SVC-ASM"),
            ("security-testing", "fedramp", "cr26-v33", "KSI-CMT-VTD"),
            (
                "admin-two-step-verification",
                "hipaa-security-rule",
                "45cfr164c-2020",
                "164.312(d)",
            ),
            (
                "admin-two-step-verification",
                "nydfs-500",
                "23nycrr500-2023",
                "500.12(a)",
            ),
            (
                "admin-two-step-verification",
                "ftc-safeguards",
                "16cfr314-2024",
                "314.4(c)(5)",
            ),
            (
                "business-continuity-policy",
                "nydfs-500",
                "23nycrr500-2023",
                "500.16(d)(1)",
            ),
            ("risk-management-policy", "nist-ai-rmf", "1.0", "MANAGE 1.3"),
            (
                "logging-and-monitoring-policy",
                "hipaa-security-rule",
                "45cfr164c-2020",
                "164.312(b)",
            ),
            (
                "logging-and-monitoring-policy",
                "nydfs-500",
                "23nycrr500-2023",
                "500.6(b)",
            ),
            ("backup-policy", "nydfs-500", "23nycrr500-2023", "500.16(e)"),
            (
                "change-management-policy",
                "nist-ai-rmf",
                "1.0",
                "MANAGE 4.1",
            ),
            ("incident-response", "nist-ai-rmf", "1.0", "MANAGE 4.1"),
            ("legal-requirements", "nist-ai-rmf", "1.0", "GOVERN 6.1"),
            (
                "program-scope-and-context",
                "nydfs-500",
                "23nycrr500-2023",
                "500.2(a)",
            ),
            (
                "security-policy",
                "hipaa-security-rule",
                "45cfr164c-2020",
                "164.306(a)",
            ),
            (
                "security-policy",
                "hipaa-security-rule",
                "45cfr164c-2020",
                "164.316(b)(2)(i)",
            ),
            (
                "risk-assessment",
                "ftc-safeguards",
                "16cfr314-2024",
                "314.3(b)",
            ),
            ("processing-arrangements", "ccpa-cpra", "2026", "CCR-7050"),
            (
                "cloud-services",
                "nydfs-500",
                "23nycrr500-2023",
                "500.11(a)(2)",
            ),
            (
                "information-transfer",
                "hipaa-security-rule",
                "45cfr164c-2020",
                "164.312(e)(1)",
            ),
            ("automated-decisions", "ccpa-cpra", "2026", "CCR-7222"),
            (
                "authentication-standard",
                "hipaa-security-rule",
                "45cfr164c-2020",
                "164.312(a)(2)(i)",
            ),
            (
                "backups",
                "hipaa-security-rule",
                "45cfr164c-2020",
                "164.308(a)(7)(ii)(D)",
            ),
            (
                "authentication-standard",
                "nist-sp-800-171",
                "r3",
                "03.01.08",
            ),
            (
                "authentication-standard",
                "cmmc",
                "2.0-32cfr170",
                "AC.L2-3.1.8",
            ),
            (
                "logging-and-monitoring",
                "nist-sp-800-171",
                "r3",
                "03.12.03",
            ),
            (
                "logging-and-monitoring",
                "cmmc",
                "2.0-32cfr170",
                "CA.L2-3.12.3",
            ),
            (
                "supplier-security-policy",
                "nist-sp-800-171",
                "r3",
                "03.17.01",
            ),
            ("information-transfer", "nist-sp-800-171", "r3", "03.08.05"),
            (
                "information-transfer",
                "cmmc",
                "2.0-32cfr170",
                "MP.L2-3.8.5",
            ),
            ("access-control-rules", "nist-sp-800-171", "r3", "03.01.01"),
            ("source-code-access", "nist-sp-800-171", "r3", "03.04.05"),
            ("security-testing", "nist-sp-800-171", "r3", "03.04.04"),
            ("information-transfer", "nist-sp-800-171", "r3", "03.01.03"),
            ("network-security", "nist-sp-800-171", "r3", "03.04.06"),
            ("cloud-services", "nist-sp-800-171", "r3", "03.01.20"),
            ("security-in-projects", "nist-sp-800-171", "r3", "03.16.01"),
            ("risk-assessment", "cmmc", "2.0-32cfr170", "RA.L2-3.11.3"),
            (
                "access-control-rules",
                "cmmc",
                "2.0-32cfr170",
                "AC.L2-3.1.3",
            ),
            ("access-requests", "cmmc", "2.0-32cfr170", "AU.L2-3.3.2"),
            ("privileged-access", "cmmc", "2.0-32cfr170", "AC.L1-b.1.ii"),
            ("privileged-access", "cmmc", "2.0-32cfr170", "AC.L2-3.1.2"),
            ("privileged-access", "cmmc", "2.0-32cfr170", "AC.L2-3.1.15"),
            ("privileged-access", "cmmc", "2.0-32cfr170", "SC.L2-3.13.3"),
            ("source-code-access", "cmmc", "2.0-32cfr170", "CM.L2-3.4.5"),
            ("change-approval", "cmmc", "2.0-32cfr170", "CM.L2-3.4.5"),
            ("endpoint-management", "cmmc", "2.0-32cfr170", "CM.L2-3.4.9"),
            (
                "vulnerability-management",
                "cmmc",
                "2.0-32cfr170",
                "SI.L2-3.14.3",
            ),
            (
                "configuration-management",
                "cmmc",
                "2.0-32cfr170",
                "CM.L2-3.4.9",
            ),
            (
                "information-transfer",
                "cmmc",
                "2.0-32cfr170",
                "AC.L2-3.1.3",
            ),
            ("encryption", "cmmc", "2.0-32cfr170", "AC.L2-3.1.17"),
            ("encryption", "cmmc", "2.0-32cfr170", "AC.L2-3.1.19"),
            ("encryption", "cmmc", "2.0-32cfr170", "IA.L2-3.5.10"),
            ("encryption", "cmmc", "2.0-32cfr170", "SC.L2-3.13.15"),
            (
                "logging-and-monitoring",
                "cmmc",
                "2.0-32cfr170",
                "AU.L2-3.3.4",
            ),
            ("network-security", "cmmc", "2.0-32cfr170", "AC.L1-b.1.iii"),
            ("network-security", "cmmc", "2.0-32cfr170", "AC.L2-3.1.16"),
            ("network-security", "cmmc", "2.0-32cfr170", "AC.L2-3.1.17"),
            ("network-security", "cmmc", "2.0-32cfr170", "AC.L2-3.1.20"),
            ("network-security", "cmmc", "2.0-32cfr170", "CM.L2-3.4.7"),
            ("network-security", "cmmc", "2.0-32cfr170", "SC.L2-3.13.3"),
            ("network-security", "cmmc", "2.0-32cfr170", "SC.L2-3.13.15"),
            ("network-security", "cmmc", "2.0-32cfr170", "SI.L2-3.14.6"),
            ("cloud-services", "cmmc", "2.0-32cfr170", "AC.L1-b.1.iii"),
            ("cloud-services", "cmmc", "2.0-32cfr170", "AC.L2-3.1.20"),
            ("physical-access", "cmmc", "2.0-32cfr170", "MP.L2-3.8.1"),
            (
                "equipment-protection",
                "cmmc",
                "2.0-32cfr170",
                "MA.L2-3.7.1",
            ),
            (
                "risk-management-policy",
                "cmmc",
                "2.0-32cfr170",
                "RA.L2-3.11.1",
            ),
        ] {
            let pack = catalogue::find(framework, edition)
                .unwrap_or_else(|| panic!("{framework}/{edition} is not shipped"));
            // A code the pack does not have (or a non-mappable section) would make the check below vacuous.
            assert!(
                pack.mappable().contains(code),
                "{framework}/{edition} has no mappable requirement {code}"
            );
            let found = library
                .entry(entry)
                .unwrap_or_else(|| panic!("{entry} is not in the library"));
            assert!(
                !found.codes(framework, edition).iter().any(|c| c == code),
                "{entry} should not map {framework} {code}"
            );
            let asks_for_the_policy = catalogue::required_policies(framework, edition)
                .iter()
                .filter(|item| item.starter_control == entry)
                .any(|item| item.requirements.iter().any(|listed| listed == code));
            assert!(
                !asks_for_the_policy,
                "{framework}/{edition} lists {code} under the policy of {entry}"
            );
        }
        for (framework, edition, covered, total, links) in [
            ("nist-csf", "2.0", 78, 106, 127),
            ("nist-sp-800-53", "r5-5.2.0", 149, 1014, 172),
            ("nist-sp-800-171", "r3", 67, 97, 84),
            ("cmmc", "2.0-32cfr170", 86, 149, 105),
            ("fedramp", "cr26-v33", 42, 289, 61),
            ("nist-ai-rmf", "1.0", 20, 72, 31),
            ("hipaa-security-rule", "45cfr164c-2020", 50, 74, 85),
            ("ccpa-cpra", "2026", 47, 67, 72),
            ("nydfs-500", "23nycrr500-2023", 55, 75, 86),
            ("ftc-safeguards", "16cfr314-2024", 35, 43, 62),
        ] {
            let pack = catalogue::find(framework, edition).unwrap();
            let linked: usize = library
                .entries
                .iter()
                .map(|entry| entry.codes(framework, edition).len())
                .sum();
            assert_eq!(
                (coverage(&library, pack, ""), linked),
                ((covered, total), links),
                "{framework}"
            );
        }
        // Non-Provider FedRAMP rules (Agency, FedRAMP PMO, Assessor/Marketplace) carry no starter control.
        let fedramp =
            catalogue::find("fedramp", "cr26-v33").expect("fedramp/cr26-v33 is not shipped");
        let fedramp_mappable = fedramp.mappable();
        for non_provider in ["AGU-AGC-AIP", "REC-IAS-ACC", "MKT-FRP-SOF"] {
            assert!(
                fedramp_mappable.contains(non_provider),
                "fedramp/cr26-v33 has no mappable requirement {non_provider}"
            );
            assert!(
                library.entries.iter().all(|entry| !entry
                    .codes("fedramp", "cr26-v33")
                    .iter()
                    .any(|c| c == non_provider)),
                "non-provider FedRAMP rule {non_provider} should stay unmapped"
            );
        }
    }

    /// Every criterion of the four added SOC 2 categories has a starter control, and the
    /// processing integrity and privacy criteria the existing controls do not meet have controls
    /// of their own.
    #[test]
    fn the_added_soc2_categories_have_a_starter_control_for_every_criterion() {
        let library = parse(SHIPPED).unwrap();
        for (framework, total, links) in [
            ("aicpa-soc2-availability", 3, 11),
            ("aicpa-soc2-confidentiality", 2, 8),
            ("aicpa-soc2-processing-integrity", 5, 7),
            ("aicpa-soc2-privacy", 18, 30),
        ] {
            let pack = catalogue::find(framework, "2017").unwrap();
            let linked: usize = library
                .entries
                .iter()
                .map(|entry| entry.codes(framework, "2017").len())
                .sum();
            assert_eq!(
                (coverage(&library, pack, ""), linked),
                ((total, total), links),
                "{framework}"
            );
        }
        let codes = |id: &str, framework: &str| library.entry(id).unwrap().codes(framework, "2017");
        assert_eq!(
            codes(
                "processing-integrity-checks",
                "aicpa-soc2-processing-integrity"
            ),
            ["PI1.2", "PI1.3", "PI1.4", "PI1.5"]
        );
        assert_eq!(
            codes("personal-data-disclosure-log", "aicpa-soc2-privacy"),
            ["P6.2", "P6.7"]
        );
        assert_eq!(
            codes("personal-data-accuracy", "aicpa-soc2-privacy"),
            ["P7.1"]
        );
    }

    #[test]
    fn the_pci_dss_pack_has_starter_controls_for_most_requirements() {
        let library = parse(SHIPPED).unwrap();
        let pack = catalogue::find("pci-dss", "4.0.1").unwrap();
        let linked: usize = library
            .entries
            .iter()
            .map(|entry| entry.codes("pci-dss", "4.0.1").len())
            .sum();
        assert_eq!((coverage(&library, pack, ""), linked), ((241, 279), 271));
        for principal in ["1.", "3.", "8.", "10.", "12."] {
            let (covered, _) = coverage(&library, pack, principal);
            assert!(covered > 0, "{principal}");
        }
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
    fn a_code_may_name_a_parent_its_pack_marks_as_a_requirement() {
        let pack = format::parse_json(
            &serde_json::json!({
                "formatVersion": 2, "framework": "nist-sp-800-53", "name": "NIST SP 800-53",
                "edition": "r5", "sourceNote": "NIST", "licenceNote": "Public domain",
                "requirements": [
                    {"identifier": "AC", "title": "Access control"},
                    {"identifier": "AC-2", "title": "Account management", "parent": "AC", "section": false},
                    {"identifier": "AC-2(1)", "title": "Automated account management", "parent": "AC-2"}
                ]
            })
            .to_string(),
        )
        .unwrap();
        let mut library = parse(SHIPPED).unwrap();
        library.entries.truncate(1);
        library.entries[0].mappings = vec![EntryMapping {
            framework: "nist-sp-800-53".into(),
            edition: "r5".into(),
            requirements: vec!["AC-2".into(), "AC-2(1)".into()],
        }];
        assert!(validate(library.clone(), std::slice::from_ref(&pack)).is_ok());
        library.entries[0].mappings[0]
            .requirements
            .push("AC".into());
        assert!(validate(library, std::slice::from_ref(&pack)).is_err());
    }

    #[test]
    fn an_invalid_library_stops_startup() {
        assert!(require_valid().is_ok());
        let mut broken: serde_json::Value = serde_json::from_str(SHIPPED).unwrap();
        broken["entries"][0]["mappings"][0]["requirements"][0] = "CC99.9".into();
        assert!(startup_check(&parse(&broken.to_string())).is_err());
        assert!(startup_check(&parse("{}")).is_err());
    }

    #[test]
    fn automated_entries_name_the_shipped_rules() {
        let library = parse(SHIPPED).unwrap();
        let named: HashSet<&str> = library
            .entries
            .iter()
            .flat_map(LibraryEntry::named_rules)
            .collect();
        let shipped: HashSet<&str> = crate::test_catalog::SHIPPED
            .iter()
            .map(|entry| entry.rule.version)
            .collect();
        assert_eq!(named, shipped);
    }

    #[test]
    fn an_entry_names_an_automated_rule_exactly_when_its_evidence_type_is_the_automated_rule() {
        let library = parse(SHIPPED).unwrap();
        let mut rule_without_type = library.clone();
        let entry = rule_without_type
            .entries
            .iter_mut()
            .find(|entry| entry.automated_rule.is_some())
            .unwrap();
        entry.evidence_type = EvidenceType::Record;
        assert!(validate(rule_without_type, catalogue::all()).is_err());
        let mut type_without_rule = library.clone();
        let entry = type_without_rule
            .entries
            .iter_mut()
            .find(|entry| entry.automated_rule.is_some())
            .unwrap();
        entry.automated_rule = None;
        assert!(validate(type_without_rule, catalogue::all()).is_err());
    }

    #[test]
    fn code_host_security_and_inventory_tests_map_to_matching_controls() {
        let library = parse(SHIPPED).unwrap();
        let tests_of = |control_id: &str| -> &[String] {
            &library
                .entry(control_id)
                .unwrap_or_else(|| panic!("missing starter control {control_id}"))
                .connector_tests
        };

        let endpoint = tests_of("endpoint-management");
        assert!(
            endpoint.iter().all(|rule| !rule.starts_with("ado-advsec-")),
            "repository code/secret scanning rules must not appear on endpoint-management: {endpoint:?}"
        );

        let security_testing = tests_of("security-testing");
        assert!(
            security_testing
                .iter()
                .any(|r| r == "ado-advsec-scanning-enabled@1")
        );
        assert!(
            security_testing
                .iter()
                .any(|r| r == "ado-advsec-critical-high-within-sla@1")
        );

        let vulnerability = tests_of("vulnerability-management");
        assert!(
            vulnerability
                .iter()
                .any(|r| r == "ado-advsec-scanning-enabled@1")
        );
        assert!(
            vulnerability
                .iter()
                .any(|r| r == "ado-advsec-critical-high-within-sla@1")
        );
        assert!(
            vulnerability
                .iter()
                .any(|r| r == "ado-advsec-secret-alerts-resolved@1")
        );

        let auth_standard = tests_of("authentication-standard");
        assert!(
            auth_standard
                .iter()
                .any(|r| r == "ado-advsec-secret-alerts-resolved@1")
        );

        let dlp = tests_of("data-leakage-prevention");
        assert!(dlp.iter().any(|r| r == "ado-advsec-scanning-enabled@1"));

        let change_approval = tests_of("change-approval");
        assert!(
            !change_approval
                .iter()
                .any(|r| r == "bitbucket-in-scope-repositories-covered@1"),
            "asset-inventory coverage rule must not appear on change-approval"
        );
        let asset_inventory = tests_of("asset-inventory");
        assert!(
            asset_inventory
                .iter()
                .any(|r| r == "bitbucket-in-scope-repositories-covered@1")
        );
    }
}
