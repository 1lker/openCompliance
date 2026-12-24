//! The evidence item set shipped with this build: named items per starter library entry,
//! written in the project's own words. It is validated before the server starts.

use std::{collections::HashSet, io, sync::OnceLock};

use serde::Deserialize;

use super::{EvidenceItemCadence, EvidenceItemDefinition, EvidenceItemNeed, EvidenceItemType};
use crate::{
    AppError, ErrorCode,
    control_register::{
        evidence_schedule::EvidenceInterval,
        policy_templates,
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
    pub(crate) name: String,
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
    /// The policy template whose policy is exactly the document the item asks for, so a policy
    /// published from it stands behind the item without anyone linking it.
    #[serde(default)]
    pub(super) policy_template: Option<String>,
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
pub fn shipped() -> Result<&'static ItemSet, AppError> {
    #[cfg(any(test, feature = "test-support"))]
    if let Some(replacement) = test_support::replacement() {
        return Ok(replacement);
    }
    loaded().as_ref().map_err(|_| {
        tracing::error!("Shipped evidence item set failed validation");
        AppError::internal(ErrorCode::AccessUnavailable)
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
        if let Some(template) = &item.policy_template
            && !matches!(policy_templates::find(template), Ok(Some(_)))
        {
            problems.push(format!(
                "evidence item {id}: unknown policy template {template}"
            ));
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
