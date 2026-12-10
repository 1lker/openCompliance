//! Operator settings of a test: the parameters its rule judges with, set on the test's own page.
//!
//! A parameter is typed: a number of days, a non-negative count, a list of names, a range or a
//! label. Its state is
//! unset, none (a list the operator confirmed empty, which is a set value), set by the operator,
//! or a default that a published source states for that exact parameter. A default is never
//! presented as the operator's own policy, and an organisation-specific list never has one.
//!
//! A run reads the settings once, judges with them and records them in the result's record, so
//! a change applies from the next run only and replay reads the recorded values, never the live
//! ones.

use std::collections::{BTreeMap, BTreeSet};

use chrono::{DateTime, NaiveDate, Utc};
use serde::{Deserialize, Serialize};
use sqlx::PgConnection;
use utoipa::ToSchema;

/// The most bytes the body of one change on a test's page holds. A value is accepted only when
/// it would fit in such a body, so no stored value is larger than one change can carry.
pub const BODY_LIMIT: usize = open_compliance_core::limits::BODY_LIMIT_16K;

/// Largest day count a [`TestParameterValue::Days`] setting accepts.
pub const MAX_DAYS: u16 = u16::MAX;

/// Largest count a [`TestParameterValue::Count`] setting accepts.
pub const MAX_COUNT: u32 = u32::MAX;

/// Parameter key used by lifecycle-catalog-backed rules for per-workspace end-of-support overrides.
pub const SUPPORT_DATE_OVERRIDES_KEY: &str = "support_date_overrides";

/// Parameter key used by ISM-1407 OS release-currency rules for per-workspace N / N-1 overrides.
pub const RELEASE_CURRENCY_OVERRIDES_KEY: &str = "release_currency_overrides";

/// Parameter key used by `aws-security-findings-timely-triage` for optional Security Hub
/// `ProductName` filtering.
pub const SECURITYHUB_THREAT_PRODUCTS_KEY: &str = "securityhub_threat_products";

/// AWS Security Hub `AwsSecurityFindingFilters.ProductName` accepts at most 20 filter items
/// (<https://docs.aws.amazon.com/securityhub/1.0/APIReference/API_AwsSecurityFindingFilters.html>).
pub const SECURITYHUB_MAX_PRODUCT_FILTERS: usize = 20;

/// The type of a parameter.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = TestParameterKind)]
pub enum Kind {
    /// A whole number of days.
    Days,
    /// A non-negative whole count.
    Count,
    /// A list of names, such as accounts or repositories.
    Names,
    /// A range of whole numbers, both ends included.
    Range,
    /// One label, such as an issue label.
    Label,
}

/// Semantic input control a client renders for a parameter.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = TestParameterControl)]
pub enum Control {
    Days,
    Count,
    Hours,
    Boolean,
    Choice,
    MultiChoice,
    SupportDateOverrides,
    Names,
    Range,
    Label,
}

/// Inclusive provider-documented numeric bounds for a `days`, `count`, `hours`, or `range` parameter.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = TestParameterBounds)]
pub struct Bounds {
    pub min: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max: Option<u32>,
}

/// UI control, numeric bounds, and allowed options declared by a parameter's owning crate.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ParameterInput {
    pub control: Control,
    pub bounds: Option<Bounds>,
    pub options: &'static [&'static str],
}

impl ParameterInput {
    /// Default input metadata derived from a parameter's wire [`Kind`].
    pub fn default_for(parameter: &Parameter) -> Self {
        match parameter.kind {
            Kind::Days => Self {
                control: Control::Days,
                bounds: Some(Bounds {
                    min: 0,
                    max: Some(u32::from(MAX_DAYS)),
                }),
                options: &[],
            },
            Kind::Count => Self {
                control: Control::Count,
                bounds: Some(Bounds {
                    min: 0,
                    max: Some(MAX_COUNT),
                }),
                options: &[],
            },
            Kind::Names => Self {
                control: Control::Names,
                bounds: None,
                options: &[],
            },
            Kind::Range => Self {
                control: Control::Range,
                bounds: Some(Bounds {
                    min: 0,
                    max: Some(u32::from(MAX_DAYS)),
                }),
                options: &[],
            },
            Kind::Label => Self {
                control: Control::Label,
                bounds: None,
                options: &[],
            },
        }
    }
}

/// Explicit input metadata for one `(rule_id, key)` parameter.
#[derive(Clone, Copy, Debug)]
pub struct RuleParameterInput {
    pub rule_id: &'static str,
    pub key: &'static str,
    pub input: ParameterInput,
}

/// A parameter's value. Its kind matches the parameter's.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum TestParameterValue {
    Days { days: u16 },
    Count { count: u32 },
    Names { names: Vec<String> },
    Range { min: u16, max: u16 },
    Label { label: String },
}

/// [`TestParameterValue`] by its short name. A field the published contract describes names
/// the type itself: the contract generator reads any type named `Value` as an arbitrary JSON
/// value.
pub type Value = TestParameterValue;

impl Value {
    pub fn kind(&self) -> Kind {
        match self {
            Self::Days { .. } => Kind::Days,
            Self::Count { .. } => Kind::Count,
            Self::Names { .. } => Kind::Names,
            Self::Range { .. } => Kind::Range,
            Self::Label { .. } => Kind::Label,
        }
    }

    /// The same value with its names trimmed, sorted and without repeats, so one list has one
    /// recorded form.
    fn normalized(self) -> Self {
        match self {
            Self::Names { names } => Self::Names {
                names: names
                    .into_iter()
                    .map(|name| name.trim().to_owned())
                    .collect::<BTreeSet<_>>()
                    .into_iter()
                    .collect(),
            },
            Self::Label { label } => Self::Label {
                label: label.trim().to_owned(),
            },
            other => other,
        }
    }
}

/// A value a default can hold: only numbers, because a list or a label is specific to the
/// organisation and never has a default.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Fixed {
    Days(u16),
    Count(u32),
    Range(u16, u16),
    Hours(u32),
}

impl Fixed {
    fn value(self) -> Value {
        match self {
            Self::Days(days) => Value::Days { days },
            Self::Count(count) => Value::Count { count },
            Self::Range(min, max) => Value::Range { min, max },
            Self::Hours(hours) => Value::Label {
                label: hours.to_string(),
            },
        }
    }
}

/// A default and the published source that states it for this exact parameter.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Sourced {
    pub value: Fixed,
    /// The source's name, such as "CISA SCuBA Google Workspace baseline".
    pub source: &'static str,
    /// The source's version or the identifier of its statement, such as
    /// "GWS.COMMONCONTROLS.6.2v1".
    pub version: &'static str,
}

impl Sourced {
    /// The default as a value.
    pub fn as_value(&self) -> Value {
        self.value.value()
    }
}

/// One parameter of a rule.
#[derive(Clone, Copy, Debug)]
pub struct Parameter {
    /// Stable key, unique within the rule.
    pub key: &'static str,
    pub label: &'static str,
    /// What the parameter decides, in one sentence.
    pub description: &'static str,
    pub kind: Kind,
    pub default: Option<Sourced>,
    /// Whether one name of a list can be one: a Directory user ID, a repository's full name.
    pub valid_name: fn(&str) -> bool,
    /// What one name is, for the refusal and the form: "Google Directory user ID".
    pub name_hint: &'static str,
    /// Whether the names of a list mean the same thing whatever their case, as GitHub's
    /// repository names do. Such names are stored and compared in lower case.
    pub ignore_case: bool,
}

impl Parameter {
    /// `value` in the one form it is stored and recorded in: names trimmed, sorted and kept
    /// once, in lower case when their case means nothing; labels trimmed, and in lower case when
    /// their case means nothing.
    pub fn normalized(&self, value: Value) -> Value {
        match value.normalized() {
            Value::Names { names } if self.ignore_case => Value::Names {
                names: names
                    .into_iter()
                    .map(|name| name.to_ascii_lowercase())
                    .collect::<BTreeSet<_>>()
                    .into_iter()
                    .collect(),
            },
            Value::Label { label } if self.ignore_case => Value::Label {
                label: label.to_ascii_lowercase(),
            },
            value => value,
        }
    }

    /// Whether `value` can be this parameter's: the same kind, each day count, name, or label
    /// accepted by `valid_name`, a range in order, a label that is not blank, and unique keys for
    /// lifecycle support-date overrides. A value is also no longer than the body of one change
    /// holds ([`BODY_LIMIT`]): that bounds how many names a list has, and a label, which names
    /// nothing with a documented length of its own. Each name is bounded by `valid_name`, by the
    /// documented length of what it names.
    pub fn accepts(&self, value: &Value) -> bool {
        if value.kind() != self.kind
            || !serde_json::to_vec(value).is_ok_and(|bytes| bytes.len() <= BODY_LIMIT)
        {
            return false;
        }
        match value {
            Value::Days { days } => (self.valid_name)(&days.to_string()),
            Value::Count { count } => (self.valid_name)(&count.to_string()),
            Value::Names { names } => self.accepts_names(names),
            Value::Range { min, max } => min <= max && vendor_range_accepts(self.key, *min, *max),
            Value::Label { label } => {
                let trimmed = label.trim();
                !trimmed.is_empty()
                    && !label.chars().any(char::is_control)
                    && (self.valid_name)(trimmed)
            }
        }
    }

    fn accepts_names(&self, names: &[String]) -> bool {
        for name in names {
            let trimmed = name.trim();
            if trimmed.is_empty() || !(self.valid_name)(trimmed) {
                return false;
            }
        }
        (self.key != SUPPORT_DATE_OVERRIDES_KEY || valid_override_list(names))
            && (self.key != RELEASE_CURRENCY_OVERRIDES_KEY || valid_currency_override_list(names))
            && (self.key != SECURITYHUB_THREAT_PRODUCTS_KEY
                || names.len() <= SECURITYHUB_MAX_PRODUCT_FILTERS)
    }
}

/// A rule's parameters.
#[derive(Clone, Copy, Debug)]
pub struct RuleParameters {
    pub rule_id: &'static str,
    pub parameters: &'static [Parameter],
}

/// A name check that admits any name without control characters.
pub fn any_name(name: &str) -> bool {
    !name.chars().any(char::is_control)
}

/// Whether `value` is a boolean label (`true` or `false`, ASCII case-insensitive).
pub fn valid_bool_label(value: &str) -> bool {
    value.eq_ignore_ascii_case("true") || value.eq_ignore_ascii_case("false")
}

/// Whether `value` is a canonical positive whole number of hours (`>= 1`, fitting in `u32`,
/// using ASCII digits only with no leading zeros or sign).
pub fn valid_positive_hours(value: &str) -> bool {
    !value.is_empty()
        && !value.starts_with('0')
        && value.as_bytes().iter().all(u8::is_ascii_digit)
        && value.parse::<u32>().is_ok_and(|hours| hours >= 1)
}

/// Whether `value` is a canonical whole number of days within `MIN..=MAX`.
pub fn valid_days_in_range<const MIN: u16, const MAX: u16>(value: &str) -> bool {
    if value.is_empty()
        || (value.len() > 1 && value.starts_with('0'))
        || !value.as_bytes().iter().all(u8::is_ascii_digit)
    {
        return false;
    }
    let Ok(days) = value.parse::<u16>() else {
        return false;
    };
    (MIN..=MAX).contains(&days)
}

/// Whether `value` is a positive whole number of days (`1..=MAX_DAYS`).
pub fn valid_positive_days(value: &str) -> bool {
    valid_days_in_range::<1, MAX_DAYS>(value)
}

fn parse_iso_date(value: &str) -> Option<NaiveDate> {
    let bytes = value.as_bytes();
    if bytes.len() != 10
        || bytes[4] != b'-'
        || bytes[7] != b'-'
        || !bytes[0..4].iter().all(u8::is_ascii_digit)
        || !bytes[5..7].iter().all(u8::is_ascii_digit)
        || !bytes[8..10].iter().all(u8::is_ascii_digit)
    {
        return None;
    }
    NaiveDate::parse_from_str(value, "%Y-%m-%d").ok()
}

/// Parses one lifecycle support-date override entry (`<key>=<YYYY-MM-DD>`) into its canonical
/// lowercased key and strict ISO calendar date.
pub fn parse_override_entry(value: &str) -> Option<(String, NaiveDate)> {
    if value
        .chars()
        .any(|ch| ch.is_control() || (ch.is_whitespace() && ch != ' '))
    {
        return None;
    }
    let (key, raw_date) = value.split_once('=')?;
    let date = parse_iso_date(raw_date)?;
    if key.is_empty() || key.contains("  ") {
        return None;
    }
    for part in key.split(':') {
        if part.is_empty() || part.starts_with(' ') || part.ends_with(' ') {
            return None;
        }
    }
    Some((key.to_ascii_lowercase(), date))
}

/// Whether `value` is a valid lifecycle support-date override entry (`<key>=<YYYY-MM-DD>`).
pub fn valid_override_entry(value: &str) -> bool {
    parse_override_entry(value).is_some()
}

fn valid_override_list(names: &[String]) -> bool {
    let mut seen = BTreeMap::new();
    for name in names {
        let Some((key, date)) = parse_override_entry(name.trim()) else {
            return false;
        };
        if let Some(existing) = seen.insert(key, date)
            && existing != date
        {
            return false;
        }
    }
    true
}

/// Parses one ISM-1407 release-currency override entry (`<key>=<latest|previous|older>`) into its
/// canonical lowercased key and [`crate::lifecycle_catalog::ReleaseCurrency`].
pub fn parse_currency_override_entry(
    value: &str,
) -> Option<(String, crate::lifecycle_catalog::ReleaseCurrency)> {
    if value
        .chars()
        .any(|ch| ch.is_control() || (ch.is_whitespace() && ch != ' '))
    {
        return None;
    }
    let (key, raw_currency) = value.split_once('=')?;
    let currency = crate::lifecycle_catalog::ReleaseCurrency::parse(raw_currency)?;
    if key.is_empty() || key.contains("  ") {
        return None;
    }
    for part in key.split(':') {
        if part.is_empty() || part.starts_with(' ') || part.ends_with(' ') {
            return None;
        }
    }
    Some((key.to_ascii_lowercase(), currency))
}

/// Whether `value` is a valid ISM-1407 release-currency override entry
/// (`<key>=<latest|previous|older>`).
pub fn valid_currency_override_entry(value: &str) -> bool {
    parse_currency_override_entry(value).is_some()
}

fn valid_currency_override_list(names: &[String]) -> bool {
    let mut seen = BTreeMap::new();
    for name in names {
        let Some((key, currency)) = parse_currency_override_entry(name.trim()) else {
            return false;
        };
        if let Some(existing) = seen.insert(key, currency)
            && existing != currency
        {
            return false;
        }
    }
    true
}

/// Reads a boolean label setting (`true` or `false`, ASCII case-insensitive), or `None` while
/// unset or not a valid boolean label.
pub fn parse_bool_setting(settings: &Settings, key: &str) -> Option<bool> {
    let label = settings.label(key)?;
    let trimmed = label.trim();
    if trimmed.eq_ignore_ascii_case("true") {
        Some(true)
    } else if trimmed.eq_ignore_ascii_case("false") {
        Some(false)
    } else {
        None
    }
}

/// Reads a positive whole-hour label setting (`>= 1`), or `None` while unset or invalid.
pub fn parse_hours_setting(settings: &Settings, key: &str) -> Option<u32> {
    let label = settings.label(key)?;
    let trimmed = label.trim();
    if !valid_positive_hours(trimmed) {
        return None;
    }
    trimmed.parse::<u32>().ok()
}

/// Reads lifecycle support-date override entries (`<key>=<YYYY-MM-DD>`) into a map keyed by
/// canonical lowercased override key. Unset or `State::None` returns an empty map.
pub fn parse_override_entries(settings: &Settings, key: &str) -> BTreeMap<String, NaiveDate> {
    let Some(names) = settings.names(key) else {
        return BTreeMap::new();
    };
    names
        .iter()
        .filter_map(|raw| parse_override_entry(raw.trim()))
        .collect()
}

/// Reads ISM-1407 release-currency override entries (`<key>=<latest|previous|older>`) into a map
/// keyed by canonical lowercased override key. Unset or `State::None` returns an empty map.
pub fn parse_currency_override_entries(
    settings: &Settings,
    key: &str,
) -> BTreeMap<String, crate::lifecycle_catalog::ReleaseCurrency> {
    let Some(names) = settings.names(key) else {
        return BTreeMap::new();
    };
    names
        .iter()
        .filter_map(|raw| parse_currency_override_entry(raw.trim()))
        .collect()
}

/// Standard insufficient-evidence detail when a required workspace test setting is unset.
pub fn missing_setting_detail(parameter: &Parameter) -> String {
    let label = parameter.label;
    let key = parameter.key;
    format!("{label} ({key}) is not set. Set it on this test's Settings page.")
}

/// Where a parameter's value comes from, as a result records it and the test's page shows it.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[serde(tag = "state", rename_all = "snake_case")]
#[schema(as = TestSettingState)]
pub enum State {
    /// No value: the operator has not decided and no published source states one.
    Unset,
    /// The operator confirmed the list is empty. A set value.
    None,
    /// The operator's value.
    Operator { value: TestParameterValue },
    /// A default a published source states for this exact parameter.
    Default {
        value: TestParameterValue,
        source: String,
        version: String,
    },
}

impl State {
    pub fn value(&self) -> Option<Value> {
        match self {
            Self::Unset => None,
            Self::None => Some(Value::Names { names: Vec::new() }),
            Self::Operator { value } | Self::Default { value, .. } => Some(value.clone()),
        }
    }

    /// The state an operator's value takes: an empty list is "none".
    fn of_operator(value: Value) -> Self {
        match value {
            Value::Names { names } if names.is_empty() => Self::None,
            value => Self::Operator { value },
        }
    }

    fn of_default(parameter: &Parameter) -> Self {
        match parameter.default {
            Some(default) => Self::Default {
                value: default.value.value(),
                source: default.source.to_owned(),
                version: default.version.to_owned(),
            },
            None => Self::Unset,
        }
    }
}

/// One value a result was judged with.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = TestSetting)]
pub struct Setting {
    pub key: String,
    pub label: String,
    #[serde(flatten)]
    #[schema(inline)]
    pub state: State,
}

/// The values one run judges a rule with.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Settings(Vec<Setting>);

impl Settings {
    pub fn new(settings: Vec<Setting>) -> Self {
        Self(settings)
    }

    /// Each parameter at its default, or unset: the values of a workspace that set nothing.
    pub fn defaults(parameters: &[Parameter]) -> Self {
        Self(
            parameters
                .iter()
                .map(|parameter| Setting {
                    key: parameter.key.to_owned(),
                    label: parameter.label.to_owned(),
                    state: State::of_default(parameter),
                })
                .collect(),
        )
    }

    /// The same values with `key` set by the operator to `value`. For tests and fixtures.
    pub fn with(mut self, key: &str, value: Value) -> Self {
        if let Some(setting) = self.0.iter_mut().find(|setting| setting.key == key) {
            setting.state = State::of_operator(value.normalized());
        }
        self
    }

    /// The same values with `key` set by the operator to `value`, normalized using `key`'s
    /// parameter definition in `parameters` (including `ignore_case`). For tests and fixtures.
    pub fn with_for(mut self, parameters: &[Parameter], key: &str, value: Value) -> Self {
        if let Some(setting) = self.0.iter_mut().find(|setting| setting.key == key) {
            let normalized = match parameters.iter().find(|parameter| parameter.key == key) {
                Some(parameter) => parameter.normalized(value),
                None => value.normalized(),
            };
            setting.state = State::of_operator(normalized);
        }
        self
    }

    pub fn all(&self) -> &[Setting] {
        &self.0
    }

    pub fn into_vec(self) -> Vec<Setting> {
        self.0
    }

    pub fn get(&self, key: &str) -> Option<&Setting> {
        self.0.iter().find(|setting| setting.key == key)
    }

    /// Whether these are values of exactly `parameters`, as a run records them: each parameter
    /// once under its own label, unset only when it has no default, "none" only for a list, an
    /// operator's value one the parameter accepts, in the one form a change stores it
    /// ([`Parameter::normalized`]) and never an empty list (which is "none"), and a default only
    /// the parameter's own published one, with its source and version.
    pub fn conforms(&self, parameters: &[Parameter]) -> bool {
        self.0.len() == parameters.len()
            && parameters.iter().all(|parameter| {
                self.0
                    .iter()
                    .filter(|setting| setting.key == parameter.key)
                    .count()
                    == 1
                    && self.get(parameter.key).is_some_and(|setting| {
                        setting.label == parameter.label
                            && match &setting.state {
                                State::Unset => parameter.default.is_none(),
                                State::None => parameter.kind == Kind::Names,
                                State::Operator { value } => {
                                    parameter.accepts(value)
                                        && State::of_operator(parameter.normalized(value.clone()))
                                            == setting.state
                                }
                                State::Default { .. } => {
                                    State::of_default(parameter) == setting.state
                                }
                            }
                    })
            })
    }

    /// The number of days `key` holds, or `None` while it is unset.
    pub fn days(&self, key: &str) -> Option<u16> {
        match self.get(key)?.state.value()? {
            Value::Days { days } => Some(days),
            _ => None,
        }
    }

    /// The non-negative count `key` holds, or `None` while it is unset.
    pub fn count(&self, key: &str) -> Option<u32> {
        match self.get(key)?.state.value()? {
            Value::Count { count } => Some(count),
            _ => None,
        }
    }

    /// The names `key` holds (empty for "none"), or `None` while it is unset.
    pub fn names(&self, key: &str) -> Option<Vec<String>> {
        match self.get(key)?.state.value()? {
            Value::Names { names } => Some(names),
            _ => None,
        }
    }

    /// The range `key` holds, or `None` while it is unset.
    pub fn range(&self, key: &str) -> Option<(u16, u16)> {
        match self.get(key)?.state.value()? {
            Value::Range { min, max } => Some((min, max)),
            _ => None,
        }
    }

    /// The label `key` holds, or `None` while it is unset.
    pub fn label(&self, key: &str) -> Option<String> {
        match self.get(key)?.state.value()? {
            Value::Label { label } => Some(label),
            _ => None,
        }
    }
}

/// The text a page or a record shows for a value.
pub fn value_text(value: &Value) -> String {
    match value {
        Value::Days { days: 1 } => "1 day".to_owned(),
        Value::Days { days } => format!("{days} days"),
        Value::Count { count } => count.to_string(),
        Value::Names { names } if names.is_empty() => "none".to_owned(),
        Value::Names { names } => names.join(", "),
        Value::Range { min, max } => format!("{min} to {max}"),
        Value::Label { label } => label.clone(),
    }
}

/// The text a record shows for one setting, with where its value comes from.
pub fn setting_text(setting: &Setting) -> String {
    match &setting.state {
        State::Unset => "not set".to_owned(),
        State::None => "none, set by operator".to_owned(),
        State::Operator { value } => format!("{}, set by operator", value_text(value)),
        State::Default {
            value,
            source,
            version,
        } => format!("{}, default ({source}, {version})", value_text(value)),
    }
}

/// A stored value, with who set it and when.
#[derive(Clone, Debug)]
pub struct Stored {
    pub key: String,
    pub value: Value,
    pub set_by: String,
    pub set_at: DateTime<Utc>,
}

/// Every stored value of `rule_id` in `workspace`, in the one form a change stores it. A stored
/// value whose shape no longer fits its parameter is left out, so the parameter reads as unset
/// rather than as a value it cannot hold.
pub async fn stored(
    connection: &mut PgConnection,
    workspace: &str,
    rule_id: &str,
    parameters: &[Parameter],
) -> Result<Vec<Stored>, sqlx::Error> {
    let rows = sqlx::query_as::<
        _,
        (
            String,
            sqlx::types::Json<serde_json::Value>,
            String,
            DateTime<Utc>,
        ),
    >(
        "SELECT parameter, value, set_by_member_id, set_at FROM test_settings
         WHERE workspace_id = $1 AND rule_id = $2 ORDER BY parameter",
    )
    .bind(workspace)
    .bind(rule_id)
    .fetch_all(connection)
    .await?;
    Ok(rows
        .into_iter()
        .filter_map(|(key, value, set_by, set_at)| {
            let value: Value = serde_json::from_value(value.0).ok()?;
            let parameter = parameters.iter().find(|parameter| parameter.key == key)?;
            parameter.accepts(&value).then(|| Stored {
                key,
                value: parameter.normalized(value),
                set_by,
                set_at,
            })
        })
        .collect())
}

/// The values a run of `rule` judges with in `workspace`: each stored value, otherwise the
/// parameter's default, otherwise unset.
pub async fn resolve(
    connection: &mut PgConnection,
    workspace: &str,
    rule: &RuleParameters,
) -> Result<Settings, sqlx::Error> {
    let stored = stored(connection, workspace, rule.rule_id, rule.parameters).await?;
    Ok(Settings(
        rule.parameters
            .iter()
            .map(|parameter| Setting {
                key: parameter.key.to_owned(),
                label: parameter.label.to_owned(),
                state: stored
                    .iter()
                    .find(|row| row.key == parameter.key)
                    .map_or_else(
                        || State::of_default(parameter),
                        |row| State::of_operator(row.value.clone()),
                    ),
            })
            .collect(),
    ))
}

/// What a change asks for: a value, "none" for a list, or back to the default (or unset).
#[derive(Clone, Debug, Deserialize, ToSchema)]
#[serde(tag = "state", rename_all = "snake_case", deny_unknown_fields)]
#[schema(as = TestSettingChange)]
pub enum Change {
    Operator { value: TestParameterValue },
    None,
    Cleared,
}

/// Why a change was refused.
#[derive(Debug, Eq, PartialEq)]
pub enum Refusal {
    /// The value does not fit the parameter.
    Invalid,
    /// A range value fell outside the vendor-documented bounds for this parameter; carries the
    /// machine-readable error code naming the parameter.
    OutOfVendorRange(&'static str),
}

/// Vendor-documented bounds on `Kind::Range` parameters (no invented caps):
/// - `minimum_approver_count` (Azure DevOps): active minimum-reviewers branch policy requires at
///   least 1 reviewer with no documented REST API maximum
///   (<https://learn.microsoft.com/en-us/cli/azure/repos/policy/approver-count?view=azure-cli-latest>).
/// - `required_approvals` (GitLab): approval rules accept 0..=100, and mandatory approval rules
///   require at least 1 reviewer (<https://docs.gitlab.com/user/project/merge_requests/approvals/rules/>).
fn vendor_range_bounds(parameter_key: &str) -> Option<(u16, Option<u16>, &'static str)> {
    match parameter_key {
        "minimum_approver_count" => Some((1, None, "invalid_minimum_approver_count")),
        "required_approvals" => Some((1, Some(100), "invalid_required_approvals")),
        _ => None,
    }
}

fn vendor_range_accepts(parameter_key: &str, min: u16, max: u16) -> bool {
    match vendor_range_bounds(parameter_key) {
        Some((lower, Some(upper), _)) => min >= lower && max <= upper,
        Some((lower, None, _)) => min >= lower,
        None => true,
    }
}

/// Applies `change` to `parameter` of `rule_id` and returns the state before and after it.
/// Writes nothing when the state does not change, except that clearing removes a stored value
/// the parameter no longer accepts. The caller's transaction holds the workspace row, taken
/// before the member's row as every workspace lock is (`access::guard_locking_workspace`), so
/// changes of one workspace's settings run one at a time and the state read before is the one
/// the change replaces.
pub async fn change(
    connection: &mut PgConnection,
    workspace: &str,
    rule_id: &str,
    parameter: &Parameter,
    change: Change,
    member: &str,
) -> Result<Result<(State, State), Refusal>, sqlx::Error> {
    let stored = sqlx::query_scalar::<_, sqlx::types::Json<serde_json::Value>>(
        "SELECT value FROM test_settings
         WHERE workspace_id = $1 AND rule_id = $2 AND parameter = $3 FOR UPDATE",
    )
    .bind(workspace)
    .bind(rule_id)
    .bind(parameter.key)
    .fetch_optional(&mut *connection)
    .await?;
    let had_row = stored.is_some();
    let before = stored
        .and_then(|value| serde_json::from_value::<Value>(value.0).ok())
        .filter(|value| parameter.accepts(value))
        .map_or_else(
            || State::of_default(parameter),
            |value| State::of_operator(parameter.normalized(value)),
        );
    let value = match change {
        Change::Operator { value } => Some(value),
        Change::None => Some(Value::Names { names: Vec::new() }),
        Change::Cleared => None,
    };
    if let Some(value) = &value
        && !parameter.accepts(value)
    {
        if let Value::Range { .. } = value
            && let Some((_, _, code)) = vendor_range_bounds(parameter.key)
        {
            return Ok(Err(Refusal::OutOfVendorRange(code)));
        }
        return Ok(Err(Refusal::Invalid));
    }
    let value = value.map(|value| parameter.normalized(value));
    let after = value
        .clone()
        .map_or_else(|| State::of_default(parameter), State::of_operator);
    // A stored value the parameter no longer accepts reads as the default; clearing still
    // removes it, and records nothing, because the state does not change.
    if after == before && (value.is_some() || !had_row) {
        return Ok(Ok((before, after)));
    }
    match value {
        Some(value) => {
            sqlx::query(
                "INSERT INTO test_settings (workspace_id, rule_id, parameter, value, set_by_member_id)
                 VALUES ($1, $2, $3, $4, $5)
                 ON CONFLICT (workspace_id, rule_id, parameter) DO UPDATE
                 SET value = EXCLUDED.value, set_by_member_id = EXCLUDED.set_by_member_id,
                     set_at = statement_timestamp()",
            )
            .bind(workspace)
            .bind(rule_id)
            .bind(parameter.key)
            .bind(sqlx::types::Json(&value))
            .bind(member)
            .execute(&mut *connection)
            .await?;
        }
        None => {
            sqlx::query(
                "DELETE FROM test_settings WHERE workspace_id = $1 AND rule_id = $2 AND parameter = $3",
            )
            .bind(workspace)
            .bind(rule_id)
            .bind(parameter.key)
            .execute(&mut *connection)
            .await?;
        }
    }
    Ok(Ok((before, after)))
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod securityhub_product_filter_tests {
    use super::*;

    const PRODUCTS: Parameter = Parameter {
        key: SECURITYHUB_THREAT_PRODUCTS_KEY,
        label: "Security Hub threat products",
        description: "Optional Security Hub ProductName allowlist.",
        kind: Kind::Names,
        default: None,
        valid_name: any_name,
        name_hint: "GuardDuty",
        ignore_case: false,
    };

    const OTHER_NAMES: Parameter = Parameter {
        key: "other_names",
        label: "Other names",
        description: "Unrelated Names parameter.",
        kind: Kind::Names,
        default: None,
        valid_name: any_name,
        name_hint: "name",
        ignore_case: false,
    };

    #[test]
    fn securityhub_threat_products_caps_at_twenty_items_while_other_names_do_not() {
        let twenty = Value::Names {
            names: (1..=SECURITYHUB_MAX_PRODUCT_FILTERS)
                .map(|i| format!("Product-{i:02}"))
                .collect(),
        };
        let twenty_one = Value::Names {
            names: (1..=SECURITYHUB_MAX_PRODUCT_FILTERS + 1)
                .map(|i| format!("Product-{i:02}"))
                .collect(),
        };
        let twenty_one_with_duplicate = Value::Names {
            names: std::iter::once("Product-01".to_owned())
                .chain((1..=SECURITYHUB_MAX_PRODUCT_FILTERS).map(|i| format!("Product-{i:02}")))
                .collect(),
        };

        assert!(PRODUCTS.accepts(&Value::Names { names: Vec::new() }));
        assert!(PRODUCTS.accepts(&twenty));
        assert!(!PRODUCTS.accepts(&twenty_one));
        assert!(!PRODUCTS.accepts(&twenty_one_with_duplicate));

        assert!(PRODUCTS.accepts(&PRODUCTS.normalized(twenty.clone())));
        assert!(!PRODUCTS.accepts(&PRODUCTS.normalized(twenty_one.clone())));
        let params = [PRODUCTS];
        let conforming = Settings::defaults(&params).with_for(&params, PRODUCTS.key, twenty);
        assert!(conforming.conforms(&params));
        let over_limit =
            Settings::defaults(&params).with_for(&params, PRODUCTS.key, twenty_one.clone());
        assert!(!over_limit.conforms(&params));

        assert!(OTHER_NAMES.accepts(&twenty_one));
    }
}
