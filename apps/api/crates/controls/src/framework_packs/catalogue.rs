//! Framework packs shipped with the product as data files.

use std::{collections::HashSet, sync::OnceLock};

use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use super::format::{self, ValidPack};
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
#[serde(rename_all = "camelCase", deny_unknown_fields)]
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

struct Shipped {
    pack: ValidPack,
    required_policies: Vec<RequiredPolicyItem>,
}

/// Splits the shipped-only policy list from the pack, so the pack itself validates and digests
/// exactly as an imported pack with the same requirements would. A list with any problem is
/// dropped and logged once; the pack is kept either way.
fn parse_shipped(text: &str, starter_entries: &HashSet<&str>) -> Option<Shipped> {
    let mut value: serde_json::Value = serde_json::from_str(text).ok()?;
    let list = value.as_object_mut()?.remove(REQUIRED_POLICIES);
    match format::parse_json(&value.to_string()) {
        Ok(pack) => {
            let required_policies = list
                .map_or(Ok(Vec::new()), |list| {
                    policy_list(&pack, list, starter_entries)
                })
                .unwrap_or_else(|problem| {
                    tracing::error!(
                        framework = %pack.file.framework,
                        problem = %problem,
                        "Shipped required policy list dropped"
                    );
                    Vec::new()
                });
            Some(Shipped {
                pack,
                required_policies,
            })
        }
        Err(problems) => {
            tracing::error!(?problems, "Shipped framework pack failed validation");
            None
        }
    }
}

fn policy_list(
    pack: &ValidPack,
    list: serde_json::Value,
    starter_entries: &HashSet<&str>,
) -> Result<Vec<RequiredPolicyItem>, String> {
    let items: Vec<RequiredPolicyItem> =
        serde_json::from_value(list).map_err(|error| error.to_string())?;
    if listed_correctly(pack, &items, starter_entries) {
        Ok(items)
    } else {
        Err("a policy or starter control repeats, or names an unknown requirement or starter control".to_owned())
    }
}

/// Each policy and each starter control appears once, the starter control is in the library,
/// and the policy answers at least one requirement of its own pack and no unknown one.
fn listed_correctly(
    pack: &ValidPack,
    items: &[RequiredPolicyItem],
    starter_entries: &HashSet<&str>,
) -> bool {
    let codes: HashSet<&str> = pack
        .file
        .requirements
        .iter()
        .map(|requirement| requirement.identifier.as_str())
        .collect();
    let mut policies = HashSet::new();
    let mut starters = HashSet::new();
    items.iter().all(|item| {
        policies.insert(item.policy.as_str())
            && starters.insert(item.starter_control.as_str())
            && starter_entries.contains(item.starter_control.as_str())
            && !item.requirements.is_empty()
            && item
                .requirements
                .iter()
                .all(|code| codes.contains(code.as_str()))
    })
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
            .filter_map(|text| {
                let parsed = parse_shipped(text, &starter_entries);
                if parsed.is_none() {
                    tracing::error!("Shipped framework pack could not be read");
                }
                parsed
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
    fn a_policy_list_with_any_problem_is_dropped_and_its_pack_kept() {
        let Some(gdpr) = SHIPPED.iter().find(|text| text.contains("\"eu-gdpr\"")) else {
            panic!("no shipped GDPR pack");
        };
        let starter_entries = HashSet::from(["data-protection-policy"]);
        let base: serde_json::Value = serde_json::from_str(gdpr).unwrap();
        let listed = |file: &serde_json::Value| {
            let Some(shipped) = parse_shipped(&file.to_string(), &starter_entries) else {
                panic!("pack dropped");
            };
            shipped.required_policies.len()
        };
        assert_eq!(listed(&base), 1);
        let first = &base[REQUIRED_POLICIES][0];
        let mut repeated = first.clone();
        repeated["policy"] = serde_json::json!("another-policy");
        let mut missing_field = first.clone();
        missing_field.as_object_mut().unwrap().remove("title");
        let broken = [
            ("need", serde_json::json!("mandatory")),
            ("note", serde_json::json!("An extra field")),
            ("requirements", serde_json::json!(["ART-999"])),
            ("starterControl", serde_json::json!("no-such-entry")),
        ];
        let mut lists: Vec<serde_json::Value> = broken
            .into_iter()
            .map(|(field, value)| {
                let mut item = first.clone();
                item[field] = value;
                serde_json::json!([item])
            })
            .collect();
        lists.push(serde_json::json!([missing_field]));
        lists.push(serde_json::json!([first, repeated]));
        for list in lists {
            let mut file = base.clone();
            file[REQUIRED_POLICIES] = list.clone();
            assert_eq!(listed(&file), 0, "{list}");
        }
    }
}
