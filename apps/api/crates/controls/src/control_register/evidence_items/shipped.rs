//! The evidence item set shipped with this build: named items per starter library entry,
//! written in the project's own words. It is validated before the server starts.

use std::{collections::HashSet, io, sync::OnceLock};

use axum::http::StatusCode;
use serde::Deserialize;

use super::{EvidenceItemCadence, EvidenceItemDefinition, EvidenceItemNeed, EvidenceItemType};
use crate::{
    ApiFailure, api_error,
    control_register::{
        evidence_schedule::EvidenceInterval,
        starter_controls::library::{self, Library},
    },
};

/// The item set file shipped with this build.
pub const SHIPPED: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../starter-controls/evidence-items.json"
));
const FORMAT_VERSION: u32 = 1;
const ITEM_ID_MAX: usize = 128;

/// One shipped item, attached to every control adopted from its starter library entry.
#[derive(Clone, Debug, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ShippedItem {
    /// Stable across item set versions: the entry ID, a slash and the item's own name.
    pub id: String,
    /// The starter library entry the item belongs to.
    pub entry: String,
    name: String,
    description: String,
    #[serde(rename = "type")]
    item_type: EvidenceItemType,
    cadence: EvidenceItemCadence,
    #[serde(default)]
    interval: Option<EvidenceInterval>,
    providing_role: String,
    need: EvidenceItemNeed,
    #[serde(default)]
    required_when: Option<String>,
    #[serde(default)]
    rule: Option<String>,
}

impl ShippedItem {
    pub fn definition(&self) -> EvidenceItemDefinition {
        EvidenceItemDefinition {
            name: self.name.clone(),
            description: self.description.clone(),
            item_type: self.item_type,
            cadence: self.cadence,
            interval: self.interval,
            providing_role: self.providing_role.clone(),
            need: self.need,
            required_when: self.required_when.clone(),
            rule: self.rule.clone(),
        }
    }
}

#[derive(Clone, Debug, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ItemSet {
    format_version: u32,
    pub version: i32,
    name: String,
    note: String,
    pub items: Vec<ShippedItem>,
}

impl ItemSet {
    /// The items of one starter library entry, in the file's order.
    pub fn of_entry<'a>(&'a self, entry: &'a str) -> impl Iterator<Item = &'a ShippedItem> {
        self.items.iter().filter(move |item| item.entry == entry)
    }
}

/// The item set shipped with this build, parsed and validated once.
fn loaded() -> &'static Result<ItemSet, Vec<String>> {
    static ITEMS: OnceLock<Result<ItemSet, Vec<String>>> = OnceLock::new();
    ITEMS.get_or_init(|| match library::require_valid() {
        Ok(library) => parse(SHIPPED, library),
        Err(error) => Err(vec![error.to_string()]),
    })
}

/// Validates the shipped item set before the server starts, so an item that names an unknown
/// starter entry or rule stops startup and the error names the item.
pub fn require_valid() -> io::Result<&'static ItemSet> {
    startup_check(loaded())
}

fn startup_check(loaded: &Result<ItemSet, Vec<String>>) -> io::Result<&ItemSet> {
    match loaded {
        Ok(items) => Ok(items),
        Err(problems) => Err(io::Error::other(format!(
            "The shipped evidence item set failed validation: {}",
            problems.join("; ")
        ))),
    }
}

/// The shipped item set. The server refuses to start when it is invalid, so this only fails in
/// a process that skipped the startup check.
pub fn shipped() -> Result<&'static ItemSet, ApiFailure> {
    #[cfg(any(test, feature = "test-support"))]
    if let Some(replacement) = test_support::replacement() {
        return Ok(replacement);
    }
    loaded().as_ref().map_err(|_| {
        tracing::error!("Shipped evidence item set failed validation");
        api_error(StatusCode::INTERNAL_SERVER_ERROR, "access_unavailable")
    })
}

pub(crate) fn parse(content: &str, library: &Library) -> Result<ItemSet, Vec<String>> {
    let set: ItemSet =
        serde_json::from_str(content).map_err(|error| vec![format!("malformed: {error}")])?;
    validate(set, library)
}

/// Every item names a starter library entry and, when it has one, a rule of the test catalog;
/// its text and fields follow the rules items written by the team follow.
pub(crate) fn validate(mut set: ItemSet, library: &Library) -> Result<ItemSet, Vec<String>> {
    let mut problems = Vec::new();
    if set.format_version != FORMAT_VERSION {
        problems.push("unsupported format version".to_owned());
    }
    if set.version < 1 {
        problems.push("item set version must be positive".to_owned());
    }
    if set.name.trim().is_empty() || set.note.trim().is_empty() {
        problems.push("the item set needs a name and a note".to_owned());
    }
    if set.items.is_empty() {
        problems.push("the item set lists no items".to_owned());
    }
    let mut ids = HashSet::new();
    for item in &mut set.items {
        let id = item.id.clone();
        let own_name = id
            .strip_prefix(&item.entry)
            .and_then(|rest| rest.strip_prefix('/'));
        if id.len() > ITEM_ID_MAX || !own_name.is_some_and(slug_shape) || !ids.insert(id.clone()) {
            problems.push(format!("evidence item {id}: invalid or duplicate id"));
        }
        if library.entry(&item.entry).is_none() {
            problems.push(format!(
                "evidence item {id}: unknown starter library entry {}",
                item.entry
            ));
        }
        if let Some(rule) = &item.rule
            && crate::test_catalog::rule_of(rule).is_none()
        {
            problems.push(format!("evidence item {id}: unknown rule {rule}"));
        }
        match item.definition().normalized() {
            Ok(definition) => {
                item.name = definition.name;
                item.description = definition.description;
                item.providing_role = definition.providing_role;
                item.required_when = definition.required_when;
            }
            Err(_) => problems.push(format!("evidence item {id}: invalid fields")),
        }
    }
    if problems.is_empty() {
        Ok(set)
    } else {
        Err(problems)
    }
}

/// Lets a test run a request against a later item set than the one this build ships, which no
/// release has produced yet.
#[cfg(any(test, feature = "test-support"))]
pub mod test_support {
    use std::future::Future;

    use super::{ItemSet, shipped};

    tokio::task_local! {
        static REPLACEMENT: &'static ItemSet;
    }

    pub(super) fn replacement() -> Option<&'static ItemSet> {
        REPLACEMENT.try_with(|set| *set).ok()
    }

    /// Runs `future` with the shipped set replaced by its successor: the next version, with each
    /// listed item (its ID and new name) renamed.
    pub async fn with_successor<F: Future>(renamed: &[(&str, &str)], future: F) -> F::Output {
        let Ok(shipped) = shipped() else {
            panic!("the shipped set is valid");
        };
        let mut set = shipped.clone();
        set.version += 1;
        for (id, name) in renamed {
            let item = set
                .items
                .iter_mut()
                .find(|item| item.id == *id)
                .expect("the renamed item is shipped");
            item.name = (*name).to_owned();
        }
        REPLACEMENT.scope(Box::leak(Box::new(set)), future).await
    }
}

fn slug_shape(value: &str) -> bool {
    value.split('-').all(|part| {
        !part.is_empty()
            && part
                .bytes()
                .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit())
    })
}

#[cfg(test)]
mod tests {
    use serde_json::Value;

    use super::*;

    fn library() -> &'static Library {
        library::require_valid().unwrap()
    }

    fn broken(change: impl FnOnce(&mut Value)) -> io::Result<ItemSet> {
        let mut file: Value = serde_json::from_str(SHIPPED).unwrap();
        change(&mut file);
        startup_check(&parse(&file.to_string(), library())).cloned()
    }

    #[test]
    fn the_shipped_item_set_is_valid_and_names_only_library_entries() {
        let set = require_valid().unwrap();
        assert!(!set.items.is_empty());
        assert!(
            set.items
                .iter()
                .all(|item| library().entry(&item.entry).is_some())
        );
        assert!(set.of_entry("access-review").next().is_some());
        assert!(set.of_entry("background-checks").next().is_some());
    }

    #[test]
    fn every_starter_library_entry_has_at_least_one_shipped_evidence_item() {
        let set = require_valid().unwrap();
        let mut uncovered: Vec<&str> = library()
            .entries
            .iter()
            .filter(|entry| set.of_entry(&entry.id).next().is_none())
            .map(|entry| entry.id.as_str())
            .collect();
        uncovered.sort_unstable();
        assert!(
            uncovered.is_empty(),
            "starter library entries without shipped evidence items: {}",
            uncovered.join(", ")
        );
    }

    #[test]
    fn no_shipped_item_sets_a_collection_interval() {
        for item in &require_valid().unwrap().items {
            assert!(
                item.interval.is_none(),
                "evidence item {} must not set a collection interval",
                item.id
            );
        }
    }

    #[test]
    fn an_item_naming_an_unknown_entry_or_rule_stops_startup_and_names_the_item() {
        let first = serde_json::from_str::<Value>(SHIPPED).unwrap()["items"][0]["id"]
            .as_str()
            .unwrap()
            .to_owned();
        let error = broken(|file| file["items"][0]["entry"] = "no-such-entry".into()).unwrap_err();
        assert!(error.to_string().contains(&first), "{error}");
        assert!(error.to_string().contains("no-such-entry"), "{error}");

        let error = broken(|file| {
            file["items"][0]["type"] = "automated".into();
            file["items"][0]["rule"] = "github.no-such-rule@1".into();
        })
        .unwrap_err();
        assert!(error.to_string().contains(&first), "{error}");
        assert!(
            error.to_string().contains("github.no-such-rule@1"),
            "{error}"
        );

        assert!(broken(|file| file["items"][1]["id"] = file["items"][0]["id"].clone()).is_err());
        assert!(broken(|file| file["formatVersion"] = 2.into()).is_err());
        assert!(startup_check(&parse("{}", library())).is_err());
    }

    #[test]
    fn every_required_when_condition_is_a_clause_that_follows_the_words_required_when() {
        for item in &require_valid().unwrap().items {
            if let Some(condition) = &item.required_when {
                assert!(
                    condition.starts_with(char::is_lowercase),
                    "evidence item {}: {condition}",
                    item.id
                );
            }
        }
    }

    #[test]
    fn eu_and_uk_shipped_evidence_applicability_gates_match_statutory_scope() {
        let set = require_valid().unwrap();
        let item = |id: &str| {
            set.items
                .iter()
                .find(|entry| entry.id == id)
                .unwrap_or_else(|| panic!("missing shipped evidence item {id}"))
        };

        // NIS2 CIR Art. 2(2) subpara. 1 proportionality calibration applies even when no
        // conditional measure is omitted, and DORA Art. 28(3) register reporting/notices apply
        // unconditionally to DORA entities.
        for id in [
            "control-applicability-rationale/applicability-justifications",
            "ict-third-party-register-of-information/authority-filings-and-notices",
        ] {
            let found = item(id);
            assert_eq!(found.need, EvidenceItemNeed::Required, "{id}");
            assert!(
                found.required_when.is_none(),
                "{id} must be unconditionally required"
            );
        }

        // DORA Art. 11(10) cost/loss ledger excludes microenterprises and Art. 16(1)
        // simplified-framework entities without inverting microenterprise applicability.
        let cost_ledger = item("major-incident-cost-and-loss-reporting/annual-cost-loss-ledger");
        assert_eq!(cost_ledger.need, EvidenceItemNeed::Required);
        let cost_when = cost_ledger
            .required_when
            .as_deref()
            .expect("annual-cost-loss-ledger must state requiredWhen");
        assert!(
            !cost_when.contains("microenterprise subject to"),
            "annual-cost-loss-ledger requiredWhen must not invert microenterprise exemption: {cost_when}"
        );

        // Conditional DORA, AI Act and CRA duties carry explicit requiredWhen clauses on every
        // required evidence item.
        for id in [
            "tlpt-tester-qualification-and-independence/internal-tester-governance",
            "ai-law-enforcement-biometric-safeguards/authorisation-records",
            "ai-law-enforcement-biometric-safeguards/post-rbi-police-file-logs",
            "ai-law-enforcement-biometric-safeguards/authority-notifications",
            "ai-real-world-testing/testing-plan-and-registration",
            "ai-real-world-testing/testing-safeguards-and-deployer-agreements",
            "product-importer-checks/pre-market-verification-and-labelling",
            "product-importer-checks/non-conformity-holds-and-risk-escalations",
            "product-distributor-checks/pre-availability-verification-records",
            "product-distributor-checks/non-conformity-holds-and-risk-notifications",
        ] {
            let found = item(id);
            assert_eq!(found.need, EvidenceItemNeed::Required, "{id}");
            assert!(
                found.required_when.is_some(),
                "{id} must state a requiredWhen applicability condition"
            );
        }

        // Art. 53(2) and Art. 54(6) exempt non-systemic-risk open-source GPAI models from
        // Annex XI/XII docs and GPAI authorised representatives, unlike Art. 53(1)(d) public
        // training summaries and Art. 22 high-risk authorised representatives.
        let gpai_docs = item("gpai-model-documentation/gpai-technical-and-downstream-docs");
        let gpai_summary = item("gpai-training-content-summary/public-training-content-summary");
        assert_eq!(gpai_docs.need, EvidenceItemNeed::Required);
        assert_eq!(gpai_summary.need, EvidenceItemNeed::Required);
        assert!(gpai_docs.required_when.is_some());
        assert!(gpai_summary.required_when.is_some());
        assert_ne!(
            gpai_docs.required_when, gpai_summary.required_when,
            "Art. 53(1)(a)-(b) docs and Art. 53(1)(d) summary must not share one applicability gate"
        );

        let hr_mandate = item("high-risk-ai-authorised-representative/written-mandate");
        let gpai_mandate = item("gpai-authorised-representative/written-mandate");
        assert_eq!(hr_mandate.need, EvidenceItemNeed::Required);
        assert_eq!(gpai_mandate.need, EvidenceItemNeed::Required);
        assert!(hr_mandate.required_when.is_some());
        assert!(gpai_mandate.required_when.is_some());
        assert_ne!(
            hr_mandate.required_when, gpai_mandate.required_when,
            "Art. 22 high-risk and Art. 54 GPAI mandates must not share one applicability gate"
        );
    }

    #[test]
    fn an_item_set_that_lists_no_items_stops_startup() {
        assert!(broken(|file| file["items"] = Value::Array(Vec::new())).is_err());
    }

    #[test]
    fn a_rule_belongs_only_to_an_automated_item_and_an_interval_only_to_a_periodic_one() {
        assert!(
            broken(|file| file["items"][0]["rule"] = "github.change-approval@1".into()).is_err()
        );
        assert!(
            broken(|file| {
                file["items"][0]["cadence"] = "kept_current".into();
                file["items"][0]["interval"] = "yearly".into();
            })
            .is_err()
        );
    }
}
