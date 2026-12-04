//! Framework packs shipped with the product as data files.

use std::{collections::HashSet, sync::OnceLock};

use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use super::format::{self, ValidPack};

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
pub(crate) struct RequiredPolicyItem {
    pub(crate) policy: String,
    pub(crate) title: String,
    pub(crate) need: PolicyNeed,
    /// Pack requirements the policy answers.
    pub(crate) requirements: Vec<String>,
    /// Starter library entry whose adopted control carries the policy.
    pub(crate) starter_control: String,
}

const REQUIRED_POLICIES: &str = "requiredPolicies";

struct Shipped {
    pack: ValidPack,
    required_policies: Vec<RequiredPolicyItem>,
}

/// Splits the shipped-only policy list from the pack, so the pack itself validates and digests
/// exactly as an imported pack with the same requirements would.
fn parse_shipped(text: &str) -> Option<Shipped> {
    let mut value: serde_json::Value = serde_json::from_str(text).ok()?;
    let list = value.as_object_mut()?.remove(REQUIRED_POLICIES);
    let required_policies = match list {
        Some(list) => serde_json::from_value(list).ok()?,
        None => Vec::new(),
    };
    match format::parse_json(&value.to_string()) {
        Ok(pack) => {
            let required_policies = if listed_correctly(&pack, &required_policies) {
                required_policies
            } else {
                tracing::error!(
                    framework = %pack.file.framework,
                    "Shipped required policy list repeats a policy or names an unknown requirement"
                );
                Vec::new()
            };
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

/// Each policy appears once and answers at least one requirement of its own pack.
fn listed_correctly(pack: &ValidPack, items: &[RequiredPolicyItem]) -> bool {
    let codes: HashSet<&str> = pack
        .file
        .requirements
        .iter()
        .map(|requirement| requirement.identifier.as_str())
        .collect();
    let mut policies = HashSet::new();
    items.iter().all(|item| {
        policies.insert(item.policy.as_str())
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
        SHIPPED
            .iter()
            .filter_map(|text| {
                let parsed = parse_shipped(text);
                if parsed.is_none() {
                    tracing::error!("Shipped framework pack could not be read");
                }
                parsed
            })
            .collect()
    })
}

/// Policies the shipped pack lists; empty for an imported or unknown pack.
pub(crate) fn required_policies(framework: &str, edition: &str) -> &'static [RequiredPolicyItem] {
    shipped()
        .iter()
        .find(|shipped| {
            shipped.pack.file.framework == framework && shipped.pack.file.edition == edition
        })
        .map_or(&[], |shipped| shipped.required_policies.as_slice())
}

const SHIPPED: [&str; 3] = [
    include_str!("../../framework-packs/aicpa-soc2-security-2017.json"),
    include_str!("../../framework-packs/iso-iec-27001-2022.json"),
    include_str!("../../framework-packs/eu-gdpr-2016-679.json"),
];

/// Every shipped pack, validated once. A shipped pack that fails validation is a build defect,
/// caught by the catalogue unit test, and is left out rather than served.
pub(crate) fn all() -> &'static [ValidPack] {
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
    use crate::control_register::starter_controls::library;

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
}
