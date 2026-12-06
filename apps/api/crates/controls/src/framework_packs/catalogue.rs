//! Framework packs shipped with the product as data files.

use std::{collections::HashSet, io, sync::OnceLock};

use serde::{Deserialize, Serialize};
use serde_json::Value;
use utoipa::ToSchema;

use super::format::{
    self, Field, IDENTIFIER_MAX, PackProblem, Place, ProblemCode, REQUIRED_POLICIES, Shape,
    ValidPack,
};
use crate::control_register::{policies::TITLE_MAX as POLICY_TITLE_MAX, starter_controls::library};

/// Why a framework lists a policy.
#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub(crate) enum PolicyNeed {
    /// The framework text demands the policy.
    Required,
    /// Required while the control is applicable; an excluded control removes the need.
    RequiredWhenApplicable,
    /// The framework names no policy; independent audit firms' guidance expects it.
    ExpectedByAuditors,
    /// Required where proportionate to the processing.
    RequiredWhenProportionate,
}

/// One policy a shipped pack lists, with the starter control a policy is linked to.
#[derive(Clone, Debug, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct RequiredPolicyItem {
    pub policy: String,
    pub(crate) title: String,
    pub(crate) need: PolicyNeed,
    /// Pack requirements the policy answers.
    pub requirements: Vec<String>,
    /// Starter library entry whose adopted control carries the policy.
    pub starter_control: String,
}

/// Every field of a required policy entry.
const POLICY_FIELDS: &[Field] = &[
    Field::required("policy", 1, Shape::Text),
    Field::required("title", 1, Shape::Text),
    Field::required("need", 1, Shape::Text),
    Field::required("requirements", 1, Shape::TextList),
    Field::required("starterControl", 1, Shape::Text),
];

struct Shipped {
    pack: ValidPack,
    required_policies: Vec<RequiredPolicyItem>,
}

/// Splits the shipped-only policy list from the pack, so the pack itself validates and digests
/// exactly as an imported pack with the same requirements would. A pack whose policy list has
/// any problem is refused with it, as a pack with a problem in its requirements is. A `null`
/// list counts as no list, as a `null` optional field does.
fn parse_shipped(text: &str, starter_entries: &HashSet<&str>) -> Result<Shipped, Vec<PackProblem>> {
    let mut object = format::read_object(text)?;
    let list = object.remove(REQUIRED_POLICIES);
    let pack = format::parse_object(object)?;
    let required_policies = match list {
        None | Some(Value::Null) => Vec::new(),
        Some(list) => policy_list(&pack, list, starter_entries)?,
    };
    Ok(Shipped {
        pack,
        required_policies,
    })
}

/// Reads the policy list. Each policy and each starter control appears once, the starter control
/// is in the library, and the policy answers at least one requirement of its own pack, never an
/// unknown requirement or a section.
fn policy_list(
    pack: &ValidPack,
    list: Value,
    starter_entries: &HashSet<&str>,
) -> Result<Vec<RequiredPolicyItem>, Vec<PackProblem>> {
    let Value::Array(entries) = list else {
        return Err(vec![
            PackProblem::new(ProblemCode::InvalidField, None, None).in_field(REQUIRED_POLICIES),
        ]);
    };
    let codes: HashSet<&str> = pack
        .file
        .requirements
        .iter()
        .map(|requirement| requirement.identifier.as_str())
        .collect();
    let mappable = pack.mappable();
    let mut problems = Vec::new();
    let mut items = Vec::new();
    let mut policies = HashSet::new();
    let mut starters = HashSet::new();
    for (index, entry) in entries.into_iter().enumerate() {
        let line = Some(index + 1);
        let Value::Object(object) = &entry else {
            problems.push(
                PackProblem::new(ProblemCode::InvalidField, line, None).in_field(REQUIRED_POLICIES),
            );
            continue;
        };
        let shape = format::field_problems(
            object,
            POLICY_FIELDS,
            pack.file.format_version,
            Place {
                line,
                identifier: object.get("policy").and_then(Value::as_str),
                prefix: "requiredPolicies.",
            },
        );
        if !shape.is_empty() {
            problems.extend(shape);
            continue;
        }
        let Ok(mut item) = serde_json::from_value::<RequiredPolicyItem>(entry.clone()) else {
            problems.push(
                PackProblem::new(
                    ProblemCode::UnknownPolicyNeed,
                    line,
                    object.get("policy").and_then(Value::as_str),
                )
                .in_field("requiredPolicies.need"),
            );
            continue;
        };
        let problem = |code: ProblemCode, identifier: &str, field: &str| {
            PackProblem::new(code, line, Some(identifier))
                .in_field(&format!("requiredPolicies.{field}"))
        };
        match format::text(&item.policy, IDENTIFIER_MAX) {
            Some(policy) => item.policy = policy,
            None => problems.push(
                PackProblem::new(ProblemCode::InvalidField, line, None)
                    .in_field("requiredPolicies.policy"),
            ),
        }
        match format::text(&item.title, POLICY_TITLE_MAX) {
            Some(title) => item.title = title,
            None => problems.push(problem(ProblemCode::InvalidField, &item.policy, "title")),
        }
        if !policies.insert(item.policy.clone()) {
            problems.push(problem(
                ProblemCode::DuplicatePolicy,
                &item.policy,
                "policy",
            ));
        }
        if !starters.insert(item.starter_control.clone()) {
            problems.push(problem(
                ProblemCode::DuplicatePolicy,
                &item.policy,
                "starterControl",
            ));
        }
        if !starter_entries.contains(item.starter_control.as_str()) {
            problems.push(problem(
                ProblemCode::UnknownStarterControl,
                &item.policy,
                "starterControl",
            ));
        }
        if item.requirements.is_empty() {
            problems.push(problem(
                ProblemCode::InvalidField,
                &item.policy,
                "requirements",
            ));
        }
        for code in &item.requirements {
            if !codes.contains(code.as_str()) {
                problems.push(problem(
                    ProblemCode::UnknownPolicyRequirement,
                    code,
                    "requirements",
                ));
            } else if !mappable.contains(code.as_str()) {
                problems.push(problem(
                    ProblemCode::PolicyNamesSection,
                    code,
                    "requirements",
                ));
            }
        }
        items.push(item);
    }
    if problems.is_empty() {
        Ok(items)
    } else {
        Err(problems)
    }
}

/// The shipped packs, each read once: those that passed, and a line for each problem of one
/// that did not, naming its file, as no valid pack is there to name.
struct Catalogue {
    packs: Vec<Shipped>,
    refusals: Vec<String>,
}

fn load(files: &[(&str, &str)], starter_entries: &HashSet<&str>) -> Catalogue {
    let mut catalogue = Catalogue {
        packs: Vec::new(),
        refusals: Vec::new(),
    };
    for (file, text) in files {
        match parse_shipped(text, starter_entries) {
            Ok(shipped) => catalogue.packs.push(shipped),
            Err(problems) => catalogue
                .refusals
                .extend(problems.iter().map(|problem| format!("{file}: {problem}"))),
        }
    }
    catalogue
}

fn catalogue() -> &'static Catalogue {
    static CATALOGUE: OnceLock<Catalogue> = OnceLock::new();
    CATALOGUE.get_or_init(|| {
        // The library as written: validating it reads these packs, so it cannot be used here.
        let library = library::deserialize(library::SHIPPED).ok();
        let starter_entries: HashSet<&str> = library
            .iter()
            .flat_map(|library| &library.entries)
            .map(|entry| entry.id.as_str())
            .collect();
        load(&SHIPPED, &starter_entries)
    })
}

fn shipped() -> &'static [Shipped] {
    &catalogue().packs
}

/// Refuses to start when a shipped pack fails validation. The error names each refused pack's
/// file and each of its problems with the rule, the field and the requirement or policy. It runs
/// before logging is set up, so the refusal is never only a log line nobody sees.
pub fn require_valid() -> io::Result<()> {
    startup_check(catalogue())
}

fn startup_check(catalogue: &Catalogue) -> io::Result<()> {
    if catalogue.refusals.is_empty() {
        Ok(())
    } else {
        Err(io::Error::other(format!(
            "The shipped framework packs failed validation: {}",
            catalogue.refusals.join("; ")
        )))
    }
}

/// Policies the shipped pack lists; empty for an imported or unknown pack.
pub fn required_policies(framework: &str, edition: &str) -> &'static [RequiredPolicyItem] {
    shipped()
        .iter()
        .find(|shipped| {
            shipped.pack.file.framework == framework && shipped.pack.file.edition == edition
        })
        .map_or(&[], |shipped| shipped.required_policies.as_slice())
}

/// A shipped pack file: its name in `apps/api/framework-packs` and its text.
macro_rules! shipped_pack {
    ($file:literal) => {
        (
            $file,
            include_str!(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/../../framework-packs/",
                $file
            )),
        )
    };
}

const SHIPPED: [(&str, &str); 6] = [
    shipped_pack!("aicpa-soc2-security-2017.json"),
    shipped_pack!("iso-iec-27001-2022.json"),
    shipped_pack!("eu-gdpr-2016-679.json"),
    shipped_pack!("tr-kvkk-6698-2024.json"),
    shipped_pack!("tr-big-rehberi-1.1-2026-03.json"),
    shipped_pack!("au-essential-eight-2023-11-ism-2026.09.4.json"),
];

/// Every shipped pack, validated once. A shipped pack that fails validation is a build defect:
/// [`require_valid`] stops the API at startup and the catalogue unit test fails on it.
pub fn all() -> &'static [ValidPack] {
    static PACKS: OnceLock<Vec<ValidPack>> = OnceLock::new();
    PACKS.get_or_init(|| {
        shipped()
            .iter()
            .map(|shipped| shipped.pack.clone())
            .collect()
    })
}

pub(crate) fn find(framework: &str, edition: &str) -> Option<&'static ValidPack> {
    all()
        .iter()
        .find(|pack| pack.file.framework == framework && pack.file.edition == edition)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Packs none of whose requirements asks for a policy document: they list no required policies.
    const PACKS_ASKING_FOR_NO_POLICY: [&str; 1] = ["au-essential-eight"];

    /// Packs whose policies no shipped template fits yet: a template written for another law would
    /// contradict theirs, so they list no required policies until templates of their own ship.
    const PACKS_AWAITING_THEIR_OWN_TEMPLATES: [&str; 1] = ["tr-kvkk"];

    fn gdpr() -> &'static str {
        let Some((_, text)) = SHIPPED
            .iter()
            .find(|(file, _)| *file == "eu-gdpr-2016-679.json")
        else {
            panic!("no shipped GDPR pack");
        };
        text
    }

    #[test]
    fn every_listed_policy_names_requirements_of_its_pack_and_a_starter_control_mapped_to_it() {
        let library = library::deserialize(library::SHIPPED).unwrap();
        let starter_entries: HashSet<&str> = library
            .entries
            .iter()
            .map(|entry| entry.id.as_str())
            .collect();
        for (file, text) in SHIPPED {
            if let Err(problems) = parse_shipped(text, &starter_entries) {
                let problems: Vec<String> = problems.iter().map(ToString::to_string).collect();
                panic!("{file} refused: {}", problems.join("; "));
            }
        }
        assert_eq!(shipped().len(), SHIPPED.len());
        let Ok(library) = library::shipped() else {
            panic!("shipped library failed validation");
        };
        for shipped in shipped() {
            let file = &shipped.pack.file;
            assert_eq!(
                shipped.required_policies.is_empty(),
                PACKS_ASKING_FOR_NO_POLICY.contains(&file.framework.as_str())
                    || PACKS_AWAITING_THEIR_OWN_TEMPLATES.contains(&file.framework.as_str()),
                "{}",
                file.framework
            );
            for item in &shipped.required_policies {
                for code in &item.requirements {
                    assert!(
                        file.requirements
                            .iter()
                            .any(|requirement| &requirement.identifier == code),
                        "{} {code}",
                        item.policy
                    );
                }
                let entry = library
                    .entries
                    .iter()
                    .find(|entry| entry.id == item.starter_control)
                    .unwrap_or_else(|| panic!("{} names no starter control", item.policy));
                assert!(
                    !entry.codes(&file.framework, &file.edition).is_empty(),
                    "{}",
                    item.policy
                );
            }
        }
    }

    /// The Required policies list merges the packs' entries on their starter control, so packs
    /// that list a policy on the same control name the same template and title: the row reads
    /// the same whichever pack was activated first.
    #[test]
    fn packs_listing_a_policy_on_one_starter_control_give_it_one_template_and_title() {
        let mut named: std::collections::HashMap<&str, (&str, &str, &str)> =
            std::collections::HashMap::new();
        for shipped in shipped() {
            for item in &shipped.required_policies {
                let first = *named.entry(item.starter_control.as_str()).or_insert((
                    item.policy.as_str(),
                    item.title.as_str(),
                    shipped.pack.file.framework.as_str(),
                ));
                assert_eq!(
                    (first.0, first.1),
                    (item.policy.as_str(), item.title.as_str()),
                    "{} lists {} differently from {}",
                    shipped.pack.file.framework,
                    item.starter_control,
                    first.2
                );
            }
        }
    }

    /// Each shipped pack reads to the content digest and requirement count pinned here. The digest
    /// is what a workspace records when it activates the pack, so an edit to a pack's content, or
    /// to how a pack is read, changes it and is pinned again with the edit.
    #[test]
    fn shipped_packs_keep_their_digests_and_requirement_counts() {
        let read: Vec<(&str, &str, &str, i64)> = all()
            .iter()
            .map(|pack| {
                (
                    pack.file.framework.as_str(),
                    pack.file.edition.as_str(),
                    pack.digest.as_str(),
                    pack.requirement_count(),
                )
            })
            .collect();
        assert_eq!(
            read,
            [
                (
                    "aicpa-soc2-security",
                    "2017",
                    "a7a45d8803dfc71391b515f3f663070c8058c50af34b5af86885fd8e59621ff9",
                    33
                ),
                (
                    "iso-iec-27001",
                    "2022",
                    "6c1d0e45bcba97aa2481583dfbbba87871dfcd7a32010091d6b9ed957745026f",
                    100
                ),
                (
                    "eu-gdpr",
                    "2016-679",
                    "e04530b4ae08f408080b22e6bd95c36ab3326f704b4ccd288ac058cb533dd819",
                    43
                ),
                (
                    "tr-kvkk",
                    "6698-2024",
                    "241559065ad989aada64e56588562307d79751a130513223bd5e98e8cb3ac989",
                    61
                ),
                (
                    "tr-big-rehberi",
                    "1.1-2026-03",
                    "2d14fecbf8a3fa9123199a2a0a90bb8f7c922bcc8a292eeb99b34b93a478820d",
                    661
                ),
                (
                    "au-essential-eight",
                    "2023-11-ism-2026.09.4",
                    "fd96f471cdf9ef479ecb953106092f83db40c29224c28dde8bc97743cb312fb7",
                    126
                ),
            ]
        );
    }

    /// Headings of the ISO/IEC 27001 and SOC 2 packs that were once the publishers' own, with the
    /// framework and identifier each belonged to. The packs title these requirements in their
    /// own words; none of the old titles may come back.
    const RETIRED_TITLES: [(&str, &str, &str); 48] = [
        ("iso-iec-27001", "5", "Leadership"),
        ("iso-iec-27001", "6", "Planning"),
        ("iso-iec-27001", "7", "Support"),
        ("iso-iec-27001", "8", "Operation"),
        ("iso-iec-27001", "9", "Performance evaluation"),
        ("iso-iec-27001", "10", "Improvement"),
        ("iso-iec-27001", "A.5", "Organizational controls"),
        ("iso-iec-27001", "A.6", "People controls"),
        ("iso-iec-27001", "A.7", "Physical controls"),
        ("iso-iec-27001", "A.8", "Technological controls"),
        ("iso-iec-27001", "A.5.5", "Contact with authorities"),
        ("iso-iec-27001", "A.5.7", "Threat intelligence"),
        ("iso-iec-27001", "A.5.11", "Return of assets"),
        ("iso-iec-27001", "A.5.14", "Information transfer"),
        ("iso-iec-27001", "A.5.16", "Identity management"),
        ("iso-iec-27001", "A.5.18", "Access rights"),
        ("iso-iec-27001", "A.5.37", "Documented operating procedures"),
        ("iso-iec-27001", "A.6.4", "Disciplinary process"),
        ("iso-iec-27001", "A.6.7", "Remote working"),
        ("iso-iec-27001", "A.7.2", "Physical entry"),
        ("iso-iec-27001", "A.7.6", "Working in secure areas"),
        ("iso-iec-27001", "A.7.10", "Storage media"),
        ("iso-iec-27001", "A.7.11", "Supporting utilities"),
        ("iso-iec-27001", "A.7.12", "Cabling security"),
        ("iso-iec-27001", "A.7.13", "Equipment maintenance"),
        (
            "iso-iec-27001",
            "A.7.14",
            "Secure disposal or reuse of equipment",
        ),
        ("iso-iec-27001", "A.8.5", "Secure authentication"),
        ("iso-iec-27001", "A.8.6", "Capacity management"),
        ("iso-iec-27001", "A.8.9", "Configuration management"),
        ("iso-iec-27001", "A.8.10", "Information deletion"),
        ("iso-iec-27001", "A.8.11", "Data masking"),
        ("iso-iec-27001", "A.8.12", "Data leakage prevention"),
        ("iso-iec-27001", "A.8.15", "Logging"),
        ("iso-iec-27001", "A.8.17", "Clock synchronisation"),
        ("iso-iec-27001", "A.8.20", "Network security"),
        ("iso-iec-27001", "A.8.23", "Web filtering"),
        ("iso-iec-27001", "A.8.25", "Secure development lifecycle"),
        (
            "iso-iec-27001",
            "A.8.26",
            "Application security requirements",
        ),
        ("iso-iec-27001", "A.8.28", "Secure coding"),
        ("iso-iec-27001", "A.8.30", "Outsourced development"),
        ("iso-iec-27001", "A.8.32", "Change management"),
        ("aicpa-soc2-security", "CC1", "Control environment"),
        ("aicpa-soc2-security", "CC3", "Risk assessment"),
        ("aicpa-soc2-security", "CC4", "Monitoring activities"),
        ("aicpa-soc2-security", "CC5", "Control activities"),
        ("aicpa-soc2-security", "CC7", "System operations"),
        ("aicpa-soc2-security", "CC8", "Change management"),
        ("aicpa-soc2-security", "CC9", "Risk mitigation"),
    ];

    /// A heading in the form in which case, hyphens and spaces, spelling variants (`s` or `z`)
    /// and plurals make no difference.
    fn heading_key(title: &str) -> String {
        title
            .to_lowercase()
            .split(|character: char| !character.is_alphanumeric())
            .filter(|word| !word.is_empty())
            .map(|word| {
                let word = word.replace('z', "s");
                match word.strip_suffix('s') {
                    Some(stem) if stem.len() > 2 => stem.to_owned(),
                    _ => word,
                }
            })
            .collect()
    }

    #[test]
    fn a_heading_differing_in_case_hyphens_spelling_or_plural_is_the_same_heading() {
        assert_eq!(
            heading_key("Re-use of Networks"),
            heading_key("reuse of network")
        );
        assert_eq!(heading_key("Life cycle"), heading_key("lifecycle"));
        assert_eq!(
            heading_key("Clock synchronisation"),
            heading_key("clock synchronization")
        );
        assert_ne!(heading_key("Backups"), heading_key("Offline backups"));
    }

    #[test]
    fn the_iso_and_soc2_packs_title_none_of_their_requirements_with_the_old_headings() {
        for (framework, identifier, retired) in RETIRED_TITLES {
            let requirement = pack_of(framework)
                .file
                .requirements
                .iter()
                .find(|requirement| requirement.identifier == identifier)
                .unwrap_or_else(|| panic!("{framework} holds no {identifier}"));
            assert_ne!(
                heading_key(&requirement.title),
                heading_key(retired),
                "{framework} {identifier} is titled {:?}, the heading it once had",
                requirement.title
            );
        }
    }

    fn pack_of(framework: &str) -> &'static ValidPack {
        all()
            .iter()
            .find(|pack| pack.file.framework == framework)
            .unwrap_or_else(|| panic!("no shipped {framework} pack"))
    }

    /// One field of what a requirement says about itself, read from the pack entry by the field's
    /// name; the gap view returns the same fields under the requirement's `details`.
    fn detail(requirement: &format::RequirementEntry, field: &str) -> Option<serde_json::Value> {
        serde_json::to_value(requirement).ok()?.get(field).cloned()
    }

    #[test]
    fn the_turkish_and_australian_packs_load_with_their_counts_edition_and_licence_credit() {
        // Framework, total entries, requirements controls map to, and what the licence note must
        // carry: the publisher's credit, the licence link and the notice of changes that
        // Creative Commons Attribution 4.0 asks for, or the statute that frees the text.
        let expected: [(&str, usize, i64, &[&str]); 3] = [
            (
                "tr-kvkk",
                69,
                61,
                &["Article 31 of Law No. 5846", "(Rehberler)"],
            ),
            (
                "tr-big-rehberi",
                741,
                661,
                &[
                    "T.C. Cumhurbaşkanlığı Siber Güvenlik Başkanlığı",
                    "https://www.siberguvenlik.gov.tr",
                    "https://creativecommons.org/licenses/by/4.0/",
                    "Changes:",
                    "translated into English",
                ],
            ),
            (
                "au-essential-eight",
                135,
                126,
                &[
                    "Commonwealth of Australia",
                    "https://www.cyber.gov.au/ism/oscal",
                    "https://creativecommons.org/licenses/by/4.0/",
                    "Changes:",
                    "excluding the Commonwealth Coat of Arms and the ASD logo",
                ],
            ),
        ];
        for (framework, entries, requirements, credits) in expected {
            let pack = pack_of(framework);
            assert_eq!(pack.file.requirements.len(), entries, "{framework}");
            assert_eq!(pack.requirement_count(), requirements, "{framework}");
            assert!(pack.file.source_edition.is_some(), "{framework}");
            for credit in credits {
                assert!(
                    pack.file.licence_note.contains(credit),
                    "{framework} licence note lacks {credit}"
                );
            }
        }
    }

    fn mappable_requirements(pack: &ValidPack) -> Vec<&format::RequirementEntry> {
        let mappable = pack.mappable();
        pack.file
            .requirements
            .iter()
            .filter(|requirement| mappable.contains(requirement.identifier.as_str()))
            .collect()
    }

    #[test]
    fn every_requirement_of_the_guide_and_the_maturity_model_states_its_level() {
        let guide = pack_of("tr-big-rehberi");
        let model = pack_of("au-essential-eight");
        for requirement in mappable_requirements(guide) {
            let level = detail(requirement, "criticalityLevel");
            let level = level.as_ref().and_then(serde_json::Value::as_str);
            assert!(
                matches!(level, Some("1" | "2" | "3" | "1,2,3")),
                "{} has criticality level {level:?}",
                requirement.identifier
            );
        }
        for requirement in mappable_requirements(model) {
            let levels: Vec<String> = detail(requirement, "maturityLevels")
                .and_then(|levels| serde_json::from_value(levels).ok())
                .unwrap_or_default();
            let distinct: HashSet<&str> = levels.iter().map(String::as_str).collect();
            assert!(
                !levels.is_empty()
                    && distinct.len() == levels.len()
                    && levels
                        .iter()
                        .all(|level| matches!(level.as_str(), "ML1" | "ML2" | "ML3")),
                "{} has maturity levels {levels:?}",
                requirement.identifier
            );
        }
        for pack in [guide, model] {
            let mappable = pack.mappable();
            for requirement in &pack.file.requirements {
                if !mappable.contains(requirement.identifier.as_str()) {
                    assert!(
                        detail(requirement, "criticalityLevel").is_none()
                            && detail(requirement, "maturityLevels").is_none(),
                        "section {} states a level",
                        requirement.identifier
                    );
                }
            }
        }
    }

    #[test]
    fn a_policy_list_with_any_problem_refuses_its_pack_naming_the_policy_and_the_rule() {
        let gdpr = gdpr();
        let starter_entries = HashSet::from(["data-protection-policy"]);
        let base: serde_json::Value = serde_json::from_str(gdpr).unwrap();
        let read = |file: &serde_json::Value| parse_shipped(&file.to_string(), &starter_entries);
        let Ok(shipped) = read(&base) else {
            panic!("GDPR pack refused");
        };
        assert_eq!(shipped.required_policies.len(), 1);
        let first = &base[REQUIRED_POLICIES][0];
        let mut repeated = first.clone();
        repeated["policy"] = serde_json::json!("another-policy");
        let mut missing_field = first.clone();
        missing_field.as_object_mut().unwrap().remove("title");
        let at = |code, line: usize, identifier: &str, field: &str| {
            (
                code,
                Some(line),
                Some(identifier.to_owned()),
                Some(format!("requiredPolicies.{field}")),
            )
        };
        let policy = "data-protection-policy";
        let mut cases: Vec<(serde_json::Value, _)> = [
            (
                "need",
                serde_json::json!("mandatory"),
                ProblemCode::UnknownPolicyNeed,
                policy,
            ),
            (
                "note",
                serde_json::json!("An extra field"),
                ProblemCode::UnknownField,
                policy,
            ),
            (
                "requirements",
                serde_json::json!(["ART-999"]),
                ProblemCode::UnknownPolicyRequirement,
                "ART-999",
            ),
            (
                "requirements",
                serde_json::json!(["S1"]),
                ProblemCode::PolicyNamesSection,
                "S1",
            ),
            (
                "requirements",
                serde_json::json!([]),
                ProblemCode::InvalidField,
                policy,
            ),
            (
                "starterControl",
                serde_json::json!("no-such-entry"),
                ProblemCode::UnknownStarterControl,
                policy,
            ),
        ]
        .into_iter()
        .map(|(field, value, code, identifier)| {
            let mut item = first.clone();
            item[field] = value;
            (
                serde_json::json!([item]),
                vec![at(code, 1, identifier, field)],
            )
        })
        .collect();
        cases.push((
            serde_json::json!([missing_field]),
            vec![at(ProblemCode::MissingField, 1, policy, "title")],
        ));
        cases.push((
            serde_json::json!([first, repeated]),
            vec![at(
                ProblemCode::DuplicatePolicy,
                2,
                "another-policy",
                "starterControl",
            )],
        ));
        for (list, expected) in cases {
            let mut file = base.clone();
            file[REQUIRED_POLICIES] = list.clone();
            let Err(problems) = read(&file) else {
                panic!("pack kept with {list}");
            };
            let named: Vec<_> = problems
                .into_iter()
                .map(|problem| {
                    (
                        problem.code,
                        problem.line,
                        problem.identifier,
                        problem.field,
                    )
                })
                .collect();
            assert_eq!(named, expected, "{list}");
        }
    }

    #[test]
    fn a_policy_may_answer_a_parent_the_pack_marks_as_a_requirement() {
        let gdpr = gdpr();
        let starter_entries = HashSet::from(["data-protection-policy"]);
        let mut file: serde_json::Value = serde_json::from_str(gdpr).unwrap();
        file["formatVersion"] = 2.into();
        file["requirements"][0]["section"] = false.into();
        file[REQUIRED_POLICIES][0]["requirements"] = serde_json::json!(["S1", "ART-24"]);
        let Ok(shipped) = parse_shipped(&file.to_string(), &starter_entries) else {
            panic!("pack refused");
        };
        assert_eq!(shipped.required_policies[0].requirements, ["S1", "ART-24"]);
    }

    /// A problem as its rule, position, requirement or policy, and field.
    type Named = (ProblemCode, Option<usize>, Option<String>, Option<String>);

    fn named(problems: Vec<PackProblem>) -> Vec<Named> {
        problems
            .into_iter()
            .map(|problem| {
                (
                    problem.code,
                    problem.line,
                    problem.identifier,
                    problem.field,
                )
            })
            .collect()
    }

    #[test]
    fn a_shipped_pack_that_names_a_field_twice_is_refused_naming_the_field() {
        let starter_entries = HashSet::from(["data-protection-policy"]);
        let read = |text: &str| match parse_shipped(text, &starter_entries) {
            Ok(_) => panic!("pack kept with a repeated field"),
            Err(problems) => named(problems),
        };
        let repeat = |old: &str, new: &str| {
            assert_eq!(gdpr().matches(old).count(), 1, "{old}");
            read(&gdpr().replacen(old, new, 1))
        };
        assert_eq!(
            repeat(
                "\"name\": \"GDPR\",",
                "\"name\": \"GDPR\", \"name\": \"General Data Protection Regulation\","
            ),
            [(
                ProblemCode::DuplicateField,
                None,
                None,
                Some("name".to_owned())
            )]
        );
        assert_eq!(
            repeat(
                "\"title\": \"Processing principles\",",
                "\"title\": \"Processing principles\", \"title\": \"Principles\","
            ),
            [(
                ProblemCode::DuplicateField,
                Some(2),
                Some("ART-5".to_owned()),
                Some("title".to_owned())
            )]
        );
        assert_eq!(
            repeat(
                "\"need\": \"required_when_proportionate\",",
                "\"need\": \"required\", \"need\": \"required_when_proportionate\","
            ),
            [(
                ProblemCode::DuplicateField,
                Some(1),
                Some("data-protection-policy".to_owned()),
                Some("requiredPolicies.need".to_owned())
            )]
        );
    }

    #[test]
    fn a_refused_shipped_pack_stops_startup_naming_its_file_field_and_rule() {
        let starter_entries = HashSet::from(["data-protection-policy"]);
        let mut file: serde_json::Value = serde_json::from_str(gdpr()).unwrap();
        file["requirements"][1]["title"] = "x".repeat(format::TITLE_MAX + 1).into();
        let long_title = file.to_string();
        let catalogue = load(
            &[
                ("eu-gdpr-2016-679.json", gdpr()),
                ("long-title.json", &long_title),
                ("not-json.json", "{"),
            ],
            &starter_entries,
        );
        assert_eq!(catalogue.packs.len(), 1);
        let Err(error) = startup_check(&catalogue) else {
            panic!("startup check passed with refused packs");
        };
        let error = error.to_string();
        for expected in [
            "long-title.json: invalid_title in field title of ART-5 at position 2",
            "not-json.json: malformed_file",
        ] {
            assert!(error.contains(expected), "{expected} not in {error}");
        }
        assert!(require_valid().is_ok());
    }

    #[test]
    fn a_policy_needs_its_key_and_title_and_a_null_list_is_no_list() {
        let starter_entries = HashSet::from(["data-protection-policy"]);
        let base: serde_json::Value = serde_json::from_str(gdpr()).unwrap();
        let read = |file: &serde_json::Value| parse_shipped(&file.to_string(), &starter_entries);
        for (field, value, identifier) in [
            ("policy", "", None),
            ("policy", "   ", None),
            ("title", "  ", Some("data-protection-policy")),
            (
                "title",
                &"x".repeat(POLICY_TITLE_MAX + 1),
                Some("data-protection-policy"),
            ),
        ] {
            let mut file = base.clone();
            file[REQUIRED_POLICIES][0][field] = value.into();
            let Err(problems) = read(&file) else {
                panic!("pack kept with a {field} of {value:?}");
            };
            assert_eq!(
                named(problems),
                [(
                    ProblemCode::InvalidField,
                    Some(1),
                    identifier.map(str::to_owned),
                    Some(format!("requiredPolicies.{field}"))
                )],
                "{field} {value:?}"
            );
        }
        let mut file = base.clone();
        file[REQUIRED_POLICIES] = serde_json::Value::Null;
        let Ok(shipped) = read(&file) else {
            panic!("a null policy list refused the pack");
        };
        assert!(shipped.required_policies.is_empty());
    }
}
