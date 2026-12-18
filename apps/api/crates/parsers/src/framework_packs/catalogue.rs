//! Framework packs shipped with the product as data files.

use std::{collections::HashSet, io, sync::OnceLock};

use serde::{Deserialize, Serialize};
use serde_json::Value;
use utoipa::ToSchema;

use super::format::{
    self, Field, IDENTIFIER_MAX, PackProblem, Place, ProblemCode, REQUIRED_POLICIES, Shape,
    ValidPack,
};
use crate::{control_register::starter_controls::library, limits::TITLE_MAX as POLICY_TITLE_MAX};

/// Why a framework lists a policy.
#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum PolicyNeed {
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
    pub title: String,
    pub need: PolicyNeed,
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

/// Shipped frameworks whose source does not number its individual requirements, so the pack's
/// identifiers are ones this project assigned.
const ASSIGNED_IDENTIFIERS: [&str; 1] = ["uk-cyber-essentials"];

/// Whether a shipped framework's identifiers were assigned by this project rather than its source.
pub fn assigns_identifiers(framework: &str) -> bool {
    ASSIGNED_IDENTIFIERS.contains(&framework)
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

const SHIPPED: [(&str, &str); 34] = [
    shipped_pack!("aicpa-soc2-security-2017.json"),
    shipped_pack!("aicpa-soc2-availability-2017.json"),
    shipped_pack!("aicpa-soc2-confidentiality-2017.json"),
    shipped_pack!("aicpa-soc2-processing-integrity-2017.json"),
    shipped_pack!("aicpa-soc2-privacy-2017.json"),
    shipped_pack!("iso-iec-27001-2022.json"),
    shipped_pack!("eu-gdpr-2016-679.json"),
    shipped_pack!("tr-kvkk-6698-2024.json"),
    shipped_pack!("tr-big-rehberi-1.1-2026-03.json"),
    shipped_pack!("au-essential-eight-2023-11-ism-2026.09.4.json"),
    shipped_pack!("eu-nis2-2022-2555-2024-2690.json"),
    shipped_pack!("eu-dora-2022-2554-l2-2024-2025.json"),
    shipped_pack!("eu-ai-act-2024-1689-2026-07-27.json"),
    shipped_pack!("eu-cra-2024-2847.json"),
    shipped_pack!("uk-gdpr-2016-679-uk-2026-09-30.json"),
    shipped_pack!("uk-cyber-essentials-v3.3.json"),
    shipped_pack!("nist-csf-2.0.json"),
    shipped_pack!("nist-sp-800-53-r5-5.2.0.json"),
    shipped_pack!("nist-sp-800-171-r3.json"),
    shipped_pack!("cmmc-2.0-32cfr170.json"),
    shipped_pack!("fedramp-cr26-v33.json"),
    shipped_pack!("nist-ai-rmf-1.0.json"),
    shipped_pack!("hipaa-security-rule-45cfr164c-2020.json"),
    shipped_pack!("ccpa-cpra-2026.json"),
    shipped_pack!("nydfs-500-23nycrr500-2023.json"),
    shipped_pack!("ftc-safeguards-16cfr314-2024.json"),
    shipped_pack!("pci-dss-4.0.1.json"),
    shipped_pack!("ca-pipeda-2025-03-04.json"),
    shipped_pack!("iso-iec-42001-2023.json"),
    shipped_pack!("iso-iec-27701-2025.json"),
    shipped_pack!("21-cfr-part-11-2026.json"),
    shipped_pack!("ferpa-2026.json"),
    shipped_pack!("fr-hds-2.0.json"),
    shipped_pack!("iso-22301-2019.json"),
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

pub fn find(framework: &str, edition: &str) -> Option<&'static ValidPack> {
    all()
        .iter()
        .find(|pack| pack.file.framework == framework && pack.file.edition == edition)
}

/// Every requirement identifier in a shipped pack paired with whether it is a non-mappable section.
pub fn shipped_requirements(framework: &str, edition: &str) -> Option<Vec<(String, bool)>> {
    let pack = find(framework, edition)?;
    let mappable = pack.mappable();
    Some(
        pack.file
            .requirements
            .iter()
            .map(|requirement| {
                let is_section = !mappable.contains(requirement.identifier.as_str());
                (requirement.identifier.clone(), is_section)
            })
            .collect(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn gdpr() -> &'static str {
        let Some((_, text)) = SHIPPED
            .iter()
            .find(|(file, _)| *file == "eu-gdpr-2016-679.json")
        else {
            panic!("no shipped GDPR pack");
        };
        text
    }

    /// Each shipped pack's content digest (recorded by workspaces on activation) and requirement
    /// count.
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
                    "e8c860bee295bb0f21f5096f85af21f3194f47782e2c7a6508b37c48b1c771fe",
                    33
                ),
                (
                    "aicpa-soc2-availability",
                    "2017",
                    "e5e07efc1017bafc96a7f56fe3463350915bb4d2c10cb90707b300816e0420ec",
                    3
                ),
                (
                    "aicpa-soc2-confidentiality",
                    "2017",
                    "1f813e9e93cb987b056ead8a6f72a373f6762c057279d9261ffc5605794f1a55",
                    2
                ),
                (
                    "aicpa-soc2-processing-integrity",
                    "2017",
                    "b529339e0280404a4e404d42ab2138d20f46e97329a6d96eebb153c3b09b664c",
                    5
                ),
                (
                    "aicpa-soc2-privacy",
                    "2017",
                    "14bd5f875d03df4ef2bab5f190e04c0a617159f8e939633bfc92f73bec3d77a0",
                    18
                ),
                (
                    "iso-iec-27001",
                    "2022",
                    "aadb7c2d7925c218c6d3171285cfbbfd901923cbb10c529e65ca88e2c62fb83d",
                    100
                ),
                (
                    "eu-gdpr",
                    "2016-679",
                    "357b29264909adb9391f0ce3773bb2a75d17f6863cc4ddf408499100b3319795",
                    43
                ),
                (
                    "tr-kvkk",
                    "6698-2024",
                    "89982dae0d27a07dd5d0287db0cb064b4ad1156565b29e9f2a799c2ab05395f1",
                    61
                ),
                (
                    "tr-big-rehberi",
                    "1.1-2026-03",
                    "96fd1151ad1937c47f58bf846e694e148a37dae4558db819602da5cc16263976",
                    661
                ),
                (
                    "au-essential-eight",
                    "2023-11-ism-2026.09.4",
                    "c4bc8785faa9220e9fb2ebf4be2fb20728b99dda5e7a62ab8905e4e6e15022a4",
                    126
                ),
                (
                    "eu-nis2",
                    "2022-2555-2024-2690",
                    "6b37853b7fade9842d4fa4311bb569839620b6d9779d517d35033ffc9e14ed9f",
                    258
                ),
                (
                    "eu-dora",
                    "2022-2554-l2-2024-2025",
                    "0b7136684c42cfc1c828856f7b217108c70fed9a3728c6e274fe7026d6739fea",
                    174
                ),
                (
                    "eu-ai-act",
                    "2024-1689-2026-07-27",
                    "b48cba5f74c90183b8d64b805d2b81a007dc3e27499ac69e69009d5b76c90a64",
                    178
                ),
                (
                    "eu-cra",
                    "2024-2847",
                    "34def6b6e8b95e937ac0ed46cfe41e4ee8c98d6e2bf47297e6dff5468ac1b6e5",
                    116
                ),
                (
                    "uk-gdpr",
                    "2016-679-uk-2026-09-30",
                    "788df908839a1238aa66f00925b008855bc4da4c395ce97f5dd5965d849967bb",
                    60
                ),
                (
                    "uk-cyber-essentials",
                    "v3.3",
                    "7b78f6bc50a4a44fc67c5a5ce20e2f13bf0c35a3468d7dd4f1788a7f263f9016",
                    40
                ),
                (
                    "nist-csf",
                    "2.0",
                    "30aa5340f9be04751d07f3e7f98b5b4c2f7cccf82ecac36f3f2da05869b14a80",
                    106
                ),
                (
                    "nist-sp-800-53",
                    "r5-5.2.0",
                    "fdbf2b24293eab8d534e2bee5ea78400b1ab6977e5024665829265717cb5d662",
                    1014
                ),
                (
                    "nist-sp-800-171",
                    "r3",
                    "e61a2c3e028b9e879e232052d6d9db47cfdef3d4783f61f49ec2e93496bec3af",
                    97
                ),
                (
                    "cmmc",
                    "2.0-32cfr170",
                    "ba26f93d839764f2f629b443b3c82a26740341e21cb2eb50a2c816ecb6746c32",
                    149
                ),
                (
                    "fedramp",
                    "cr26-v33",
                    "212c6b5ad55e6adf06b8323e0d7bcf2f27c37ca1d661d90a8928d8a5a2d0284f",
                    289
                ),
                (
                    "nist-ai-rmf",
                    "1.0",
                    "c5483109d905e5257aa712ffc9b82a155c08acc758464822fe8a4b0ae6fc6a7e",
                    72
                ),
                (
                    "hipaa-security-rule",
                    "45cfr164c-2020",
                    "5af847faa804ceff15c8401088ce4339e6924344760a652fd1b03f2efc1d055f",
                    74
                ),
                (
                    "ccpa-cpra",
                    "2026",
                    "2059bb0f076a1ee0af875a1e4733ad9057ab67f463754275cf4a9ea150178b5e",
                    67
                ),
                (
                    "nydfs-500",
                    "23nycrr500-2023",
                    "aee4e5759b435bfeda4aa4e3afb6d8614f8b7224661df933b5817542aff55fba",
                    75
                ),
                (
                    "ftc-safeguards",
                    "16cfr314-2024",
                    "382fadddd5dea573c0e9814413c680c60e3d35b2d210415e6808230ce0ba69d0",
                    43
                ),
                (
                    "pci-dss",
                    "4.0.1",
                    "7581395135c16a70031b6dc5264ad7355bbb1e9e6abec80f0f59e5cdbad3ab65",
                    279
                ),
                (
                    "ca-pipeda",
                    "2025-03-04",
                    "6634a73075e08aa4011691f5d7b2b0380e4bbd505458ae8f8e33c56151bffd0e",
                    29
                ),
                (
                    "iso-iec-42001",
                    "2023",
                    "84d4191839d69d99789c658529c398a6ce946c7a4f4438dc6404eb21f68d821d",
                    45
                ),
                (
                    "iso-iec-27701",
                    "2025",
                    "1f898bd943a229ca21c4a7fcfea57c6a651eb75ac369dea58cd3ab6a88ff41c6",
                    85
                ),
                (
                    "21-cfr-part-11",
                    "2026",
                    "45b9ae97b6673b58f8100950dfb2caa9df61f1ef9e0c178f42eed5dbb5399450",
                    26
                ),
                (
                    "ferpa",
                    "2026",
                    "5fb00801391a19d03b54bf1a456a4042fbd31b8f18064219d807d3974cd4e7a1",
                    21
                ),
                (
                    "fr-hds",
                    "2.0",
                    "021b3d3281e1a76ff710b05770542bdf2cc857dfecae5bd9e634309b21acd012",
                    31
                ),
                (
                    "iso-22301",
                    "2019",
                    "58bfc4944ea93b32bcfaca3c4214ba3b36204f10cbd7dc5e62e3bf183cd03500",
                    36
                ),
            ]
        );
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
}
