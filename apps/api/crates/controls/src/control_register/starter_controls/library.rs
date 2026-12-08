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
            ("tr-big-rehberi", "1.1-2026-03", 654, 661, 809),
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
                "3.2.11.10",
                "3.2.6.3",
                "3.3.1.10",
                "3.6.1.4",
                "3.6.2.2",
                "4.1.1.3",
                "4.5.1.1",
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
        ] {
            let found = library.entries.iter().find(|item| item.id == entry);
            let codes = found.unwrap().codes("tr-big-rehberi", "1.1-2026-03");
            assert!(!codes.iter().any(|c| c == code), "{entry}: {code}");
        }
    }

    #[test]
    fn ian_201_starter_library_gap_closures_keep_their_contracts() {
        let library = parse(SHIPPED).unwrap();
        assert!(
            library.version >= 38,
            "expected starter library version >= 38, got {}",
            library.version
        );
        assert_eq!(library.entries.len(), 171);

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
        assert_maps(
            "coordinated-vulnerability-disclosure",
            "aicpa-soc2-security",
            "2017",
            "CC2.3",
        );
        assert_maps(
            "coordinated-vulnerability-disclosure",
            "iso-iec-27001",
            "2022",
            "A.8.8",
        );
        assert_maps("endpoint-management", "iso-iec-27001", "2022", "A.7.7");
        assert_maps("endpoint-management", "iso-iec-27001", "2022", "A.7.9");
        assert_maps(
            "tenant-isolation",
            "tr-big-rehberi",
            "1.1-2026-03",
            "4.3.1.14",
        );

        for (entry_id, code) in [
            ("encryption", "4.1.4.3"),
            ("web-application-and-server-hardening", "4.1.1.7"),
            ("data-leakage-prevention", "4.1.1.5"),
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

        for (entry_id, code) in [
            ("program-scope-and-context", "4.5.1.1"),
            ("privacy-by-design", "4.1.1.3"),
            ("privacy-by-design", "4.1.1.5"),
            ("privacy-by-design", "4.1.1.7"),
            ("privacy-by-design", "4.1.4.3"),
            ("physical-access", "3.6.1.4"),
            ("physical-access", "3.6.2.2"),
            ("network-security", "3.2.11.10"),
            ("outsourced-development", "3.2.6.3"),
            ("endpoint-management", "3.3.1.10"),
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
