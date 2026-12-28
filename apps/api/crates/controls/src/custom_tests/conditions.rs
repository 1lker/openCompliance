//! The conditions of a custom test and how they judge one resource. A resource whose facts leave a
//! condition open is undecided: it never passes and never fails.

use std::{cmp::Ordering, collections::HashMap};

use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use super::source::{Field, MatchKey, Operator, Place, Source, SourceList, ValueType};
use crate::{
    custom_lists::ColumnType,
    limits::{TEXT_MAX, TITLE_MAX},
};

/// Whether a resource meets every condition or at least one.
#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = CustomTestMatch)]
pub enum Match {
    All,
    Any,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = CustomTestCondition)]
pub struct Condition {
    pub field: Field,
    /// The tag's key for `tag`, the column's name for `column`; absent for any other field.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key: Option<String>,
    /// What the column held when the condition was written, for `column` only. A record that holds
    /// another type now is undecided: `yes` is neither the same as `true` nor different from it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub column_type: Option<ColumnType>,
    pub operator: Operator,
    /// The value to compare with, as text; absent for `is_set` and `is_not_set`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value: Option<String>,
}

/// What a custom test judges and what a resource needs to pass.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = CustomTestConditions)]
pub struct Conditions {
    pub source: Source,
    /// The list to judge, for `custom_list` only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_list: Option<SourceList>,
    /// The test applies to the resources that meet all of these; to every resource when empty.
    pub applies_to: Vec<Condition>,
    #[serde(rename = "match")]
    pub matching: Match,
    /// What a resource the test applies to needs to pass: at least one condition, unless the test
    /// compares with another source.
    pub passes_when: Vec<Condition>,
    /// What another source has to say about the same resource, besides `passesWhen`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub compared_with: Option<Comparison>,
}

/// Whether the other source has to hold a matching record.
#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = CustomTestExpected)]
pub enum Expected {
    Present,
    Absent,
}

/// A second source and the record it must, or must not, hold for a resource to pass.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = CustomTestComparison)]
pub struct Comparison {
    /// Another source than the one the test judges; for `custom_list` it may be another list.
    pub source: Source,
    /// The list to compare with, for `custom_list` only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_list: Option<SourceList>,
    /// Which both sources have.
    pub match_by: MatchKey,
    pub expected: Expected,
    /// Only a record that meets all of these counts; any matching one when empty.
    pub having: Vec<Condition>,
}

/// The records of the second source, by what they are matched by.
#[derive(Default)]
pub(super) struct Others {
    by_key: HashMap<String, Vec<Option<bool>>>,
    /// Whether a record that may count does not say what it is matched by, so that nothing can be
    /// said to be absent.
    unmatchable: bool,
}

impl Others {
    /// Adds a record: its key, if it has one, and whether it meets the comparison's conditions.
    pub fn add(&mut self, key: Option<String>, counts: Option<bool>) {
        match key {
            Some(key) => self.by_key.entry(key).or_default().push(counts),
            None => self.unmatchable |= counts != Some(false),
        }
    }

    /// Whether a record that counts has this key; `None` when that is open. A key that several
    /// records have tells none of them apart, so it leaves the answer open.
    fn holds(&self, key: Option<&str>, expected: Expected) -> Option<bool> {
        match self.by_key.get(key?).map_or(&[][..], Vec::as_slice) {
            [Some(true)] => Some(true),
            // The record it matches does not count. One that does not say what it is matched by
            // may still belong to the resource, so nothing is said to be absent beside one.
            [Some(false)] if !(self.unmatchable && expected == Expected::Absent) => Some(false),
            [] if !self.unmatchable => Some(false),
            _ => None,
        }
    }

    /// How many records share their key with another one.
    pub fn shared(&self) -> usize {
        self.by_key
            .values()
            .map(Vec::len)
            .filter(|records| *records > 1)
            .sum()
    }
}

impl Comparison {
    pub(super) fn place(&self) -> Place {
        Place::new(self.source, self.source_list.as_ref())
    }

    /// What its records are called in a receipt: one of them, and several.
    pub(super) fn names(&self) -> (String, String) {
        self.source.names(self.source_list.as_ref())
    }

    fn normalized(self, judged: Place) -> Option<Self> {
        let shared = |source: Source| source.match_keys().contains(&self.match_by);
        if self.place() == judged
            || !names_its_list(self.source, self.source_list.as_ref())
            || !shared(judged.source)
            || !shared(self.source)
        {
            return None;
        }
        let source = self.source;
        Some(Self {
            having: self
                .having
                .into_iter()
                .map(|condition| condition.normalized(source))
                .collect::<Option<Vec<_>>>()?,
            ..self
        })
    }

    /// Whether the resource with this key meets the comparison; `None` when that is open.
    pub(super) fn judge(&self, key: Option<&str>, others: &Others) -> Option<bool> {
        let held = others.holds(key, self.expected)?;
        Some(held == (self.expected == Expected::Present))
    }

    /// Whether a record of the second source meets the conditions to count.
    pub(super) fn counts(
        &self,
        fact: impl Fn(&Condition) -> Fact,
        at: DateTime<Utc>,
    ) -> Option<bool> {
        every(
            self.having
                .iter()
                .map(|condition| condition.judge(&fact(condition), at)),
        )
    }

    /// The comparison as a sentence of a receipt.
    pub(super) fn sentence(&self) -> String {
        let (one, _) = self.names();
        let having: Vec<String> = self.having.iter().map(Condition::sentence).collect();
        let having = if having.is_empty() {
            String::new()
        } else {
            format!(" where {}", having.join(" and "))
        };
        let there_is = match self.expected {
            Expected::Present => "there is at least one",
            Expected::Absent => "there is no",
        };
        format!(
            "{there_is} {one} with the same {}{having}",
            self.match_by.text()
        )
    }
}

/// Whether a list is named exactly where the source is one.
fn names_its_list(source: Source, list: Option<&SourceList>) -> bool {
    match source {
        Source::CustomList => Place::new(source, list).list.is_some(),
        _ => list.is_none(),
    }
}

/// One fact as the inventory holds it.
#[derive(Clone, Debug, PartialEq)]
pub(super) enum Fact {
    /// The source did not report it.
    Unknown,
    /// Known to be missing: no owner, no such tag.
    Unset,
    /// Known to be there, with nothing to compare.
    Set,
    YesNo(bool),
    Number(f64),
    Text(String),
    List(Vec<String>),
    Seen(DateTime<Utc>),
}

impl Fact {
    /// Whether the value of a column has the type `kind`.
    fn is_a(&self, kind: ColumnType) -> bool {
        matches!(
            (kind, self),
            (ColumnType::YesNo, Self::YesNo(_))
                | (ColumnType::Number, Self::Number(_))
                | (ColumnType::Text, Self::Text(_))
        )
    }
}

/// The number `text` writes, or `None` when it is not one.
fn number(text: &str) -> Option<f64> {
    text.parse().ok().filter(|number: &f64| number.is_finite())
}

/// The numbers of a version, or `None` when `text` does not name exactly one. A number without a
/// dot is a version only when it is the whole text: in "Windows Server 2012 R2" it is a name.
fn version(text: &str) -> Option<Vec<u64>> {
    let numbers = |word: &str| {
        word.split('.')
            .map(|part| part.parse::<u64>().ok())
            .collect::<Option<Vec<_>>>()
    };
    let text = text.trim();
    let mut found = text.split_whitespace().filter_map(numbers);
    let version = found.next()?;
    let clear = found.next().is_none() && (version.len() > 1 || numbers(text).is_some());
    clear.then_some(version)
}

fn compare_versions(left: &[u64], right: &[u64]) -> Ordering {
    (0..left.len().max(right.len()))
        .map(|at| {
            let part = |version: &[u64]| version.get(at).copied().unwrap_or(0);
            part(left).cmp(&part(right))
        })
        .find(|order| order.is_ne())
        .unwrap_or(Ordering::Equal)
}

impl Condition {
    /// The condition with its text trimmed, or `None` when `source` cannot answer it.
    fn normalized(self, source: Source) -> Option<Self> {
        if !source.fields().contains(&self.field)
            || !self.field.operators().contains(&self.operator)
        {
            return None;
        }
        let text = |value: Option<String>| {
            value.map(|value| value.trim().to_owned()).filter(|value| {
                !value.is_empty()
                    && value.chars().count() <= TITLE_MAX
                    && !value.chars().any(char::is_control)
            })
        };
        let key = match self.field {
            Field::Tag | Field::Column => Some(text(self.key)?),
            _ if self.key.is_some() => return None,
            _ => None,
        };
        let value_type = match (self.field, self.column_type) {
            (Field::Column, Some(kind)) => {
                let (operators, value_type) = kind.choices();
                operators.contains(&self.operator).then_some(value_type)?
            }
            // A column that never held a value has no type; whether it is set can still be asked.
            (Field::Column, None) if !self.operator.takes_value() => ValueType::None,
            (Field::Column, None) | (_, Some(_)) => return None,
            (field, None) => field.value_type(),
        };
        let value = if self.operator.takes_value() {
            let value = text(self.value)?;
            let valid = match value_type {
                ValueType::Number => number(&value).is_some(),
                ValueType::YesNo => matches!(value.as_str(), "true" | "false"),
                ValueType::Choice => self.field.options().contains(&value.as_str()),
                ValueType::Text => true,
                ValueType::Days => {
                    value.bytes().all(|byte| byte.is_ascii_digit()) && value.parse::<u32>().is_ok()
                }
                ValueType::Version => {
                    version(&value).is_some() && !value.contains(char::is_whitespace)
                }
                ValueType::None => false,
            };
            valid.then_some(Some(value))?
        } else if self.value.is_some() {
            return None;
        } else {
            None
        };
        Some(Self { key, value, ..self })
    }

    /// The condition as a sentence of a receipt.
    pub(super) fn sentence(&self) -> String {
        let field = match &self.key {
            Some(key) => format!("{} \"{key}\"", self.field.text()),
            None => self.field.text().to_owned(),
        };
        let value_type = self
            .column_type
            .map_or(self.field.value_type(), |kind| kind.choices().1);
        let value = match (value_type, self.value.as_deref()) {
            (_, None) => return format!("{field} {}", self.operator.text()),
            (ValueType::YesNo, Some(value)) => {
                if value == "true" { "yes" } else { "no" }.to_owned()
            }
            (ValueType::Text, Some(value)) => format!("\"{value}\""),
            (_, Some(value)) => value.to_owned(),
        };
        format!("{field} {} {value}", self.operator.text())
    }

    /// Whether `fact` is a column's value of another type than the condition was written for, so that
    /// it leaves the condition open. Only a column can change its type: every other field has one,
    /// whatever its source sends.
    pub(super) fn is_other_type(&self, fact: &Fact) -> bool {
        !matches!(fact, Fact::Unknown | Fact::Unset)
            && !matches!(self.operator, Operator::IsSet | Operator::IsNotSet)
            && self.column_type.is_some_and(|kind| !fact.is_a(kind))
    }

    /// Whether `fact` meets the condition at `at`; `None` when the fact leaves it open.
    pub(super) fn judge(&self, fact: &Fact, at: DateTime<Utc>) -> Option<bool> {
        let expected = self.value.as_deref().unwrap_or_default().to_lowercase();
        let same = |text: &str| text.to_lowercase() == expected;
        match (self.operator, fact) {
            (_, Fact::Unknown) => None,
            (Operator::IsSet, fact) => Some(*fact != Fact::Unset),
            (Operator::IsNotSet, fact) => Some(*fact == Fact::Unset),
            // What is known to be missing is and holds nothing.
            (Operator::IsNot | Operator::DoesNotContain, Fact::Unset) => Some(true),
            (_, Fact::Unset) => Some(false),
            // Values of two types are neither the same nor different.
            (_, fact) if self.is_other_type(fact) => None,
            (Operator::Is, Fact::YesNo(value)) => Some(expected == value.to_string()),
            (Operator::IsNot, Fact::YesNo(value)) => Some(expected != value.to_string()),
            (Operator::Is, Fact::Number(value)) => Some(number(&expected) == Some(*value)),
            (Operator::IsNot, Fact::Number(value)) => Some(number(&expected) != Some(*value)),
            (Operator::AtLeast, Fact::Number(value)) => Some(*value >= number(&expected)?),
            (Operator::AtMost, Fact::Number(value)) => Some(*value <= number(&expected)?),
            (Operator::Is, Fact::Text(text)) => Some(same(text)),
            (Operator::IsNot, Fact::Text(text)) => Some(!same(text)),
            (Operator::Contains, Fact::Text(text)) => Some(text.to_lowercase().contains(&expected)),
            (Operator::DoesNotContain, Fact::Text(text)) => {
                Some(!text.to_lowercase().contains(&expected))
            }
            (Operator::StartsWith, Fact::Text(text)) => {
                Some(text.to_lowercase().starts_with(&expected))
            }
            (Operator::Contains, Fact::List(items)) => Some(items.iter().any(|item| same(item))),
            (Operator::DoesNotContain, Fact::List(items)) => {
                Some(!items.iter().any(|item| same(item)))
            }
            (Operator::AtLeast, Fact::Text(text)) if self.field == Field::OsVersion => {
                Some(compare_versions(&version(text)?, &version(&expected)?).is_ge())
            }
            (Operator::AtLeast | Operator::AtMost, Fact::Seen(seen)) => {
                let limit = Duration::days(i64::from(expected.parse::<u32>().ok()?));
                Some(if self.operator == Operator::AtLeast {
                    at - *seen >= limit
                } else {
                    at - *seen <= limit
                })
            }
            _ => None,
        }
    }
}

/// How a test judges one resource.
#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = CustomTestVerdict)]
pub enum Verdict {
    Passed,
    Failed,
    /// The source did not report a fact the conditions need.
    Undecided,
    /// The test does not apply to the resource.
    LeftOut,
}

impl Conditions {
    pub(super) fn place(&self) -> Place {
        Place::new(self.source, self.source_list.as_ref())
    }

    /// What its resources are called in a receipt: one of them, and several.
    pub(super) fn names(&self) -> (String, String) {
        self.source.names(self.source_list.as_ref())
    }

    /// The lists the conditions name.
    pub(super) fn lists_mut(&mut self) -> impl Iterator<Item = &mut SourceList> {
        self.source_list.iter_mut().chain(
            self.compared_with
                .iter_mut()
                .filter_map(|comparison| comparison.source_list.as_mut()),
        )
    }

    /// The conditions with their text trimmed, or `None` when the source cannot answer them or
    /// their sentence does not fit a definition.
    pub(super) fn normalized(self) -> Option<Self> {
        let source = self.source;
        let place = self.place();
        if !names_its_list(source, self.source_list.as_ref()) {
            return None;
        }
        let each = |conditions: Vec<Condition>| {
            conditions
                .into_iter()
                .map(|condition| condition.normalized(source))
                .collect::<Option<Vec<_>>>()
        };
        let conditions = Self {
            source,
            source_list: self.source_list,
            applies_to: each(self.applies_to)?,
            matching: self.matching,
            passes_when: each(self.passes_when)?,
            compared_with: match self.compared_with {
                Some(comparison) => Some(comparison.normalized(place)?),
                None => None,
            },
        };
        ((!conditions.passes_when.is_empty() || conditions.compared_with.is_some())
            && conditions.passes_when_text().chars().count() <= TEXT_MAX
            && conditions.fails_when_text().chars().count() <= TEXT_MAX)
            .then_some(conditions)
    }

    fn population_text(&self) -> String {
        let (one, _) = self.names();
        if self.applies_to.is_empty() {
            return one;
        }
        let filter: Vec<String> = self.applies_to.iter().map(Condition::sentence).collect();
        format!("{one} where {}", filter.join(" and "))
    }

    /// What passing takes, as the definition and every receipt state it.
    pub(super) fn passes_when_text(&self) -> String {
        let needed: Vec<String> = self.passes_when.iter().map(Condition::sentence).collect();
        let joined = needed.join(match self.matching {
            Match::All => " and ",
            Match::Any => " or ",
        });
        let joined = match (&self.compared_with, needed.len()) {
            (None, _) => joined,
            (Some(comparison), 0) => comparison.sentence(),
            (Some(comparison), 1) => format!("{joined} and {}", comparison.sentence()),
            (Some(comparison), _) => format!("({joined}) and {}", comparison.sentence()),
        };
        format!("For every {}: {joined}.", self.population_text())
    }

    pub(super) fn fails_when_text(&self) -> String {
        format!(
            "At least one {} does not meet the conditions.",
            self.population_text()
        )
    }

    /// Judges a resource by its facts at `at` and by the comparison with the other source, `None`
    /// without one. Names the conditions it does not meet, and says whether the comparison is
    /// among what it does not meet.
    pub(super) fn judge(
        &self,
        fact: impl Fn(&Condition) -> Fact,
        at: DateTime<Utc>,
        compared: Option<Option<bool>>,
    ) -> (Verdict, Vec<Condition>, bool) {
        let judge = |condition: &Condition| condition.judge(&fact(condition), at);
        let applies = every(self.applies_to.iter().map(judge));
        if applies == Some(false) {
            return (Verdict::LeftOut, Vec::new(), false);
        }
        let results: Vec<Option<bool>> = self.passes_when.iter().map(judge).collect();
        let met = match self.matching {
            _ if results.is_empty() => Some(true),
            Match::All => every(results.iter().copied()),
            // At least one is met unless none is.
            Match::Any => every(results.iter().map(|met| met.map(|met| !met))).map(|none| !none),
        };
        let met = every([met, compared.unwrap_or(Some(true))].into_iter());
        let verdict = match (applies, met) {
            (Some(true), Some(true)) => Verdict::Passed,
            (Some(true), Some(false)) => Verdict::Failed,
            _ => Verdict::Undecided,
        };
        if verdict == Verdict::Passed {
            return (verdict, Vec::new(), false);
        }
        let wanted = (verdict == Verdict::Failed).then_some(false);
        let open = self
            .applies_to
            .iter()
            .filter(|condition| wanted.is_none() && judge(condition).is_none());
        let unmet = self
            .passes_when
            .iter()
            .zip(&results)
            .filter(|(_, met)| **met == wanted)
            .map(|(condition, _)| condition);
        (
            verdict,
            open.chain(unmet).cloned().collect(),
            compared == Some(wanted),
        )
    }
}

/// Whether every answer is yes: one no settles it, and otherwise one open answer leaves it open.
fn every(answers: impl Iterator<Item = Option<bool>>) -> Option<bool> {
    let mut open = false;
    for answer in answers {
        match answer {
            Some(false) => return Some(false),
            None => open = true,
            Some(true) => {}
        }
    }
    (!open).then_some(true)
}
