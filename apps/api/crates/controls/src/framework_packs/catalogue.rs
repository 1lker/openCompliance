//! Framework packs shipped with the product as data files.

use std::{collections::HashSet, sync::OnceLock};

use serde::{Deserialize, Serialize};
use serde_json::Value;
use utoipa::ToSchema;

use super::format::{self, Field, PackProblem, Place, ProblemCode, Shape, ValidPack};
use crate::control_register::starter_controls::library;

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
    pub(crate) policy: String,
    pub(crate) title: String,
    pub(crate) need: PolicyNeed,
    /// Pack requirements the policy answers.
    pub requirements: Vec<String>,
    /// Starter library entry whose adopted control carries the policy.
    pub starter_control: String,
}

const REQUIRED_POLICIES: &str = "requiredPolicies";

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
/// any problem is refused with it, as a pack with a problem in its requirements is.
fn parse_shipped(text: &str, starter_entries: &HashSet<&str>) -> Result<Shipped, Vec<PackProblem>> {
    let mut value: Value = serde_json::from_str(text).map_err(|error| {
        vec![PackProblem::new(
            ProblemCode::MalformedFile,
            Some(error.line()),
            None,
        )]
    })?;
    let list = value
        .as_object_mut()
        .and_then(|object| object.remove(REQUIRED_POLICIES));
    let pack = format::parse_json(&value.to_string())?;
    let required_policies = match list {
        Some(list) => policy_list(&pack, list, starter_entries)?,
        None => Vec::new(),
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
        let Ok(item) = serde_json::from_value::<RequiredPolicyItem>(entry.clone()) else {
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

/// The framework and edition a pack file names, for a refusal that has no valid pack to name.
fn pack_name(text: &str) -> String {
    let value: Value = serde_json::from_str(text).unwrap_or_default();
    let part = |field: &str| value[field].as_str().unwrap_or("?").to_owned();
    format!("{}/{}", part("framework"), part("edition"))
}

fn shipped() -> &'static [Shipped] {
    static PACKS: OnceLock<Vec<Shipped>> = OnceLock::new();
    PACKS.get_or_init(|| {
        // The library as written: validating it reads these packs, so it cannot be used here.
        let library = library::deserialize(library::SHIPPED).ok();
        let starter_entries: HashSet<&str> = library
            .iter()
            .flat_map(|library| &library.entries)
            .map(|entry| entry.id.as_str())
            .collect();
        SHIPPED
            .iter()
            .filter_map(|text| match parse_shipped(text, &starter_entries) {
                Ok(shipped) => Some(shipped),
                Err(problems) => {
                    let pack = pack_name(text);
                    for problem in &problems {
                        tracing::error!(%pack, %problem, "Shipped framework pack refused");
                    }
                    None
                }
            })
            .collect()
    })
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

const SHIPPED: [&str; 3] = [
    include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../framework-packs/aicpa-soc2-security-2017.json"
    )),
    include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../framework-packs/iso-iec-27001-2022.json"
    )),
    include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../framework-packs/eu-gdpr-2016-679.json"
    )),
];

/// Every shipped pack, validated once. A shipped pack that fails validation is a build defect,
/// caught by the catalogue unit test, and is left out rather than served.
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

    #[test]
    fn every_listed_policy_names_requirements_of_its_pack_and_a_starter_control_mapped_to_it() {
        let library = library::deserialize(library::SHIPPED).unwrap();
        let starter_entries: HashSet<&str> = library
            .entries
            .iter()
            .map(|entry| entry.id.as_str())
            .collect();
        for text in SHIPPED {
            if let Err(problems) = parse_shipped(text, &starter_entries) {
                let problems: Vec<String> = problems.iter().map(ToString::to_string).collect();
                panic!("{} refused: {}", pack_name(text), problems.join("; "));
            }
        }
        assert_eq!(shipped().len(), SHIPPED.len());
        let Ok(library) = library::shipped() else {
            panic!("shipped library failed validation");
        };
        for shipped in shipped() {
            let file = &shipped.pack.file;
            assert!(!shipped.required_policies.is_empty(), "{}", file.framework);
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

    /// The shipped packs read exactly as they did before format version 2: the same content
    /// digest, which workspaces recorded on activation, and the same requirement count.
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
                    "bb6dcae493a0b76e7e3c79037ac38bafd32455458607b944632f334b7447f68c",
                    33
                ),
                (
                    "iso-iec-27001",
                    "2022",
                    "679b9b2cb6a58a03fa9cf6f10f67f8a18d598bcfe6c46849b1b2c827a2d21fc9",
                    100
                ),
                (
                    "eu-gdpr",
                    "2016-679",
                    "e04530b4ae08f408080b22e6bd95c36ab3326f704b4ccd288ac058cb533dd819",
                    43
                ),
            ]
        );
    }

    #[test]
    fn a_policy_list_with_any_problem_refuses_its_pack_naming_the_policy_and_the_rule() {
        let Some(gdpr) = SHIPPED.iter().find(|text| text.contains("\"eu-gdpr\"")) else {
            panic!("no shipped GDPR pack");
        };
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
        let Some(gdpr) = SHIPPED.iter().find(|text| text.contains("\"eu-gdpr\"")) else {
            panic!("no shipped GDPR pack");
        };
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
}
