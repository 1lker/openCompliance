//! Framework pack data format, shared by shipped packs and operator imports.

use std::{
    cell::RefCell,
    collections::{HashMap, HashSet},
    fmt,
};

use chrono::{Datelike, NaiveDate};
use open_compliance_core::canonical_json::sha256_hex;
use serde::{
    Deserialize, Serialize,
    de::{self, DeserializeSeed, MapAccess, SeqAccess, Visitor},
};
use serde_json::{Map, Value};
use utoipa::ToSchema;

/// The format version of a pack read from CSV, which holds only identifiers, titles and parents.
pub(crate) const FORMAT_VERSION: u32 = 1;
/// The newest format version. Version 2 adds the source's own edition, what the source says about
/// each requirement, and the mark that tells a parent requirement from a section.
pub(crate) const LATEST_FORMAT_VERSION: u32 = 2;
pub const IDENTIFIER_MAX: usize = crate::limits::ID_MAX;
pub const EDITION_MAX: usize = 32;
pub(crate) const TITLE_MAX: usize = crate::limits::TITLE_MAX;
const NOTE_MAX: usize = crate::limits::TEXT_MAX;
const CSV_HEADER: [&str; 3] = ["identifier", "title", "parent"];

/// The JSON shape a field's value must have before its content is checked.
#[derive(Clone, Copy, Debug, PartialEq)]
pub(crate) enum Shape {
    Count,
    Text,
    Flag,
    Date,
    TextList,
    List,
}

impl Shape {
    fn fits(self, value: &Value) -> bool {
        match self {
            Self::Count => value.as_u64().is_some(),
            Self::Text => value.is_string(),
            Self::Flag => value.is_boolean(),
            Self::Date => value.as_str().is_some_and(full_date),
            Self::TextList => value
                .as_array()
                .is_some_and(|items| items.iter().all(Value::is_string)),
            Self::List => value.is_array(),
        }
    }
}

/// A date written `YYYY-MM-DD`, in the years 1 to 9999.
fn full_date(text: &str) -> bool {
    text.len() == 10
        && text.bytes().enumerate().all(|(index, byte)| match index {
            4 | 7 => byte == b'-',
            _ => byte.is_ascii_digit(),
        })
        && text
            .parse::<NaiveDate>()
            .is_ok_and(|day| (1..=9999).contains(&day.year()))
}

/// A field the format names: its key, the first format version that has it, the shape of its
/// value, and whether a file must give it.
#[derive(Debug)]
pub(crate) struct Field {
    pub(crate) name: &'static str,
    since: u32,
    shape: Shape,
    required: bool,
}

impl Field {
    pub(crate) const fn required(name: &'static str, since: u32, shape: Shape) -> Self {
        Self {
            name,
            since,
            shape,
            required: true,
        }
    }

    pub(crate) const fn optional(name: &'static str, since: u32, shape: Shape) -> Self {
        Self {
            name,
            since,
            shape,
            required: false,
        }
    }
}

/// The pack field that holds a shipped pack's policy list.
pub(crate) const REQUIRED_POLICIES: &str = "requiredPolicies";

/// Every field of a pack file.
const PACK_FIELDS: &[Field] = &[
    Field::required("formatVersion", 1, Shape::Count),
    Field::required("framework", 1, Shape::Text),
    Field::required("name", 1, Shape::Text),
    Field::required("edition", 1, Shape::Text),
    Field::optional("sourceEdition", 2, Shape::Text),
    Field::required("sourceNote", 1, Shape::Text),
    Field::required("licenceNote", 1, Shape::Text),
    Field::optional("legacyFramework", 1, Shape::Text),
    Field::optional(REQUIRED_POLICIES, 1, Shape::List),
    Field::required("requirements", 1, Shape::List),
];

/// Every field of a requirement. The fields from version 2 after `section` are the
/// [`RequirementDetails`].
const REQUIREMENT_FIELDS: &[Field] = &[
    Field::required("identifier", 1, Shape::Text),
    Field::required("title", 1, Shape::Text),
    Field::optional("parent", 1, Shape::Text),
    Field::optional("description", 1, Shape::Text),
    Field::optional("section", 2, Shape::Flag),
    Field::optional("appliesFrom", 2, Shape::Date),
    Field::optional("appliesFromAnnexI", 2, Shape::Date),
    Field::optional("effectiveMandatoryFrom", 2, Shape::Date),
    Field::optional("amendedBy", 2, Shape::Text),
    Field::optional("amendedFrom", 2, Shape::Date),
    Field::optional("role", 2, Shape::Text),
    Field::optional("entityScope", 2, Shape::Text),
    Field::optional("riskClass", 2, Shape::Text),
    Field::optional("kind", 2, Shape::Text),
    Field::optional("level", 2, Shape::Text),
    Field::optional("criticalityLevel", 2, Shape::Text),
    Field::optional("maturityLevels", 2, Shape::TextList),
    Field::optional("baselines", 2, Shape::TextList),
    Field::optional("specificationType", 2, Shape::Text),
    Field::optional("oscalId", 2, Shape::Text),
];

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct PackFile {
    pub(crate) format_version: u32,
    pub(crate) framework: String,
    pub(crate) name: String,
    pub(crate) edition: String,
    /// The edition as the source names it, where `edition` is a shorter key for it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) source_edition: Option<String>,
    pub(crate) source_note: String,
    pub(crate) licence_note: String,
    /// Free-text citation framework whose references this pack can resolve.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) legacy_framework: Option<String>,
    /// A shipped pack's policy list. Only the shipped catalogue reads it; an imported file's
    /// list is ignored, so a shipped pack file imports as is.
    #[serde(default, skip_serializing)]
    pub(crate) required_policies: Option<serde::de::IgnoredAny>,
    pub(crate) requirements: Vec<RequirementEntry>,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct RequirementEntry {
    pub(crate) identifier: String,
    pub(crate) title: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) parent: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) description: Option<String>,
    /// `true` when the item only groups requirements, `false` when it is a requirement controls
    /// map to even though other requirements sit under it. Unsaid, an item is a section exactly
    /// when it is the parent of another.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) section: Option<bool>,
    #[serde(flatten)]
    pub(crate) details: RequirementDetails,
}

/// What a pack's source says about a requirement: from when and to whom it applies, how the
/// source classifies it, and the source's own references. Values are kept as the source writes
/// them; a list of values in one text stays one text.
#[derive(Clone, Debug, Default, Deserialize, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct RequirementDetails {
    /// The date the requirement starts to apply.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    applies_from: Option<NaiveDate>,
    /// The date it starts to apply to the products the source's Annex I lists.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    applies_from_annex_i: Option<NaiveDate>,
    /// The date it becomes mandatory, where the source gives one apart from `appliesFrom`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    effective_mandatory_from: Option<NaiveDate>,
    /// The act that amended the requirement, as the source cites it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    amended_by: Option<String>,
    /// The date the amended text applies from.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    amended_from: Option<NaiveDate>,
    /// Who the requirement applies to, in the source's terms.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    role: Option<String>,
    /// Which entities the requirement applies to, in the source's terms.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    entity_scope: Option<String>,
    /// The risk or obligation class the requirement applies to, in the source's terms.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    risk_class: Option<String>,
    /// The source's name for this kind of item, such as a control or a control enhancement.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    kind: Option<String>,
    /// The source's level for the requirement.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    level: Option<String>,
    /// The source's criticality level for the requirement.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    criticality_level: Option<String>,
    /// The maturity levels the requirement belongs to.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    maturity_levels: Option<Vec<String>>,
    /// The baselines the requirement belongs to; empty when it belongs to none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    baselines: Option<Vec<String>>,
    /// Whether the source makes the item required or addressable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    specification_type: Option<String>,
    /// The source's machine-readable identifier for the requirement.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    oscal_id: Option<String>,
}

impl RequirementDetails {
    pub(crate) fn is_empty(&self) -> bool {
        self == &Self::default()
    }

    /// The text values with their field names.
    pub(super) fn texts(&mut self) -> [(&'static str, &mut Option<String>); 9] {
        [
            ("amendedBy", &mut self.amended_by),
            ("role", &mut self.role),
            ("entityScope", &mut self.entity_scope),
            ("riskClass", &mut self.risk_class),
            ("kind", &mut self.kind),
            ("level", &mut self.level),
            ("criticalityLevel", &mut self.criticality_level),
            ("specificationType", &mut self.specification_type),
            ("oscalId", &mut self.oscal_id),
        ]
    }

    /// The list values with their field names.
    pub(super) fn lists(&mut self) -> [(&'static str, &mut Option<Vec<String>>); 2] {
        [
            ("maturityLevels", &mut self.maturity_levels),
            ("baselines", &mut self.baselines),
        ]
    }
}

/// One validation problem. `line` is the 1-based CSV line when the pack came from CSV, otherwise
/// the 1-based position of the requirement, or of the policy in `requiredPolicies`. `identifier`
/// is the requirement the problem is about, or the policy when it is about a policy entry itself.
#[derive(Clone, Debug, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct PackProblem {
    pub(crate) code: ProblemCode,
    #[schema(required = true)]
    pub(crate) line: Option<usize>,
    #[schema(required = true)]
    pub(crate) identifier: Option<String>,
    /// The field the problem is in, as the file names it. A field of a `requiredPolicies` entry
    /// starts with `requiredPolicies.`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) field: Option<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub(crate) enum ProblemCode {
    MalformedFile,
    UnsupportedFormatVersion,
    /// The format names no field by this name.
    UnknownField,
    /// The field belongs to a later format version than the file declares.
    FieldNotInFormatVersion,
    /// A field the format requires is missing.
    MissingField,
    /// The same object names the field twice.
    DuplicateField,
    /// The field's value has the wrong shape or content.
    InvalidField,
    /// A required policy's `need` is not one the format names.
    UnknownPolicyNeed,
    /// Two required policies name the same policy or the same starter control.
    DuplicatePolicy,
    /// A required policy names a starter control the library does not hold.
    UnknownStarterControl,
    /// A required policy names a requirement the pack does not hold.
    UnknownPolicyRequirement,
    /// A required policy names a section, which controls, and so policies, cannot answer.
    PolicyNamesSection,
    InvalidFramework,
    InvalidEdition,
    InvalidName,
    InvalidNote,
    UnknownLegacyFramework,
    NoRequirements,
    InvalidIdentifier,
    DuplicateIdentifier,
    EmptyTitle,
    InvalidTitle,
    InvalidDescription,
    MissingParent,
    ParentCycle,
    MalformedRow,
    NoControls,
    InvalidObjective,
    InvalidScope,
    InvalidReviewInterval,
    UnknownRequirement,
    AmbiguousRequirement,
    /// A publisher's file is not in the form this version reads; `field` names the part.
    UnreadablePublisherFile,
}

impl PackProblem {
    pub(crate) fn new(code: ProblemCode, line: Option<usize>, identifier: Option<&str>) -> Self {
        Self {
            code,
            line,
            identifier: identifier.map(str::to_owned),
            field: None,
        }
    }

    /// The same problem, naming the field it is in.
    pub(crate) fn in_field(mut self, field: &str) -> Self {
        self.field = Some(field.to_owned());
        self
    }
}

/// The problem as one line for logs and test failures: the rule, then the field, the requirement
/// or policy, and its position.
impl fmt::Display for PackProblem {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let code = serde_json::to_value(self.code).unwrap_or_default();
        write!(formatter, "{}", code.as_str().unwrap_or("problem"))?;
        if let Some(field) = &self.field {
            write!(formatter, " in field {field}")?;
        }
        if let Some(identifier) = &self.identifier {
            write!(formatter, " of {identifier}")?;
        }
        if let Some(line) = self.line {
            write!(formatter, " at position {line}")?;
        }
        Ok(())
    }
}

/// A pack that passed validation, with requirements in file order.
#[derive(Clone, Debug)]
pub struct ValidPack {
    pub(crate) file: PackFile,
    pub(crate) digest: String,
}

impl ValidPack {
    /// Identifiers of the requirements users can map controls to: every entry that is not a
    /// section. An entry is a section when the pack marks it so, or when the pack leaves it
    /// unmarked and it is the parent of another entry.
    pub(crate) fn mappable(&self) -> HashSet<&str> {
        let parents: HashSet<&str> = self
            .file
            .requirements
            .iter()
            .filter_map(|requirement| requirement.parent.as_deref())
            .collect();
        self.file
            .requirements
            .iter()
            .filter(|requirement| {
                !requirement
                    .section
                    .unwrap_or_else(|| parents.contains(requirement.identifier.as_str()))
            })
            .map(|requirement| requirement.identifier.as_str())
            .collect()
    }

    /// How many requirements users can map controls to.
    pub(crate) fn requirement_count(&self) -> i64 {
        self.mappable().len() as i64
    }

    /// Canonical framework key of this pack (e.g. `uk-gdpr`).
    pub fn framework(&self) -> &str {
        &self.file.framework
    }

    /// Canonical edition key of this pack (e.g. `2016-679-uk-2026-09-30`).
    pub fn edition(&self) -> &str {
        &self.file.edition
    }

    /// Display name of this pack.
    pub fn name(&self) -> &str {
        &self.file.name
    }

    /// Optional legacy citation framework identifier declared by this pack.
    pub fn legacy_framework(&self) -> Option<&str> {
        self.file.legacy_framework.as_deref()
    }
}

/// Where the fields of one JSON object sit in a pack file, for the problems found in them.
#[derive(Clone, Copy)]
pub(crate) struct Place<'a> {
    pub(crate) line: Option<usize>,
    pub(crate) identifier: Option<&'a str>,
    /// Put before each field name, such as `requiredPolicies.`.
    pub(crate) prefix: &'static str,
}

/// Problems with the fields of one JSON object: a field the format does not name, a field of a
/// later format version, a value of the wrong shape, and a required field that is missing. A
/// `null` value of an optional field counts as absent.
pub(crate) fn field_problems(
    object: &Map<String, Value>,
    fields: &[Field],
    version: u32,
    place: Place<'_>,
) -> Vec<PackProblem> {
    let problem = |code: ProblemCode, name: &str| {
        PackProblem::new(code, place.line, place.identifier)
            .in_field(&format!("{}{name}", place.prefix))
    };
    let mut problems = Vec::new();
    for (name, value) in object {
        match fields.iter().find(|field| field.name == name) {
            None => problems.push(problem(ProblemCode::UnknownField, name)),
            Some(field) if field.since > version => {
                problems.push(problem(ProblemCode::FieldNotInFormatVersion, name));
            }
            Some(field) if !(field.shape.fits(value) || (value.is_null() && !field.required)) => {
                problems.push(problem(ProblemCode::InvalidField, name));
            }
            Some(_) => {}
        }
    }
    for field in fields {
        if field.required && field.since <= version && !object.contains_key(field.name) {
            problems.push(problem(ProblemCode::MissingField, field.name));
        }
    }
    problems
}

/// One step from a pack file's top object down to a value inside it.
#[derive(Clone, Debug)]
enum Step {
    Key(String),
    Index(usize),
}

/// Reads JSON into a value as serde does, and records each key an object repeats with the path
/// to that object. Serde keeps the last value of a repeated key and says nothing.
struct Checked<'a> {
    path: Vec<Step>,
    repeated: &'a RefCell<Vec<(Vec<Step>, String)>>,
}

impl Checked<'_> {
    fn at(&self, step: Step) -> Self {
        let mut path = self.path.clone();
        path.push(step);
        Self {
            path,
            repeated: self.repeated,
        }
    }
}

impl<'de> DeserializeSeed<'de> for Checked<'_> {
    type Value = Value;

    fn deserialize<D: de::Deserializer<'de>>(self, deserializer: D) -> Result<Value, D::Error> {
        deserializer.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for Checked<'_> {
    type Value = Value;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("a JSON value")
    }

    fn visit_bool<E>(self, value: bool) -> Result<Value, E> {
        Ok(Value::Bool(value))
    }

    fn visit_i64<E>(self, value: i64) -> Result<Value, E> {
        Ok(value.into())
    }

    fn visit_u64<E>(self, value: u64) -> Result<Value, E> {
        Ok(value.into())
    }

    fn visit_f64<E>(self, value: f64) -> Result<Value, E> {
        Ok(serde_json::Number::from_f64(value).map_or(Value::Null, Value::Number))
    }

    fn visit_str<E>(self, value: &str) -> Result<Value, E> {
        Ok(Value::String(value.to_owned()))
    }

    fn visit_string<E>(self, value: String) -> Result<Value, E> {
        Ok(Value::String(value))
    }

    fn visit_unit<E>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut items: A) -> Result<Value, A::Error> {
        let mut values = Vec::new();
        while let Some(value) = items.next_element_seed(self.at(Step::Index(values.len())))? {
            values.push(value);
        }
        Ok(Value::Array(values))
    }

    fn visit_map<A: MapAccess<'de>>(self, mut entries: A) -> Result<Value, A::Error> {
        let mut object = Map::new();
        while let Some(key) = entries.next_key::<String>()? {
            let value = entries.next_value_seed(self.at(Step::Key(key.clone())))?;
            if object.insert(key.clone(), value).is_some() {
                self.repeated.borrow_mut().push((self.path.clone(), key));
            }
        }
        Ok(Value::Object(object))
    }
}

/// The problem for a key an object repeats. A repeat in a requirement or a `requiredPolicies`
/// entry names that entry and its position; a repeat deeper down names the field that holds it.
fn repeated_problem(file: &Map<String, Value>, path: &[Step], key: &str) -> PackProblem {
    let (list, index, rest) = match path {
        [Step::Key(list), Step::Index(index), rest @ ..]
            if list == "requirements" || list == REQUIRED_POLICIES =>
        {
            (Some(list.as_str()), Some(*index), rest)
        }
        _ => (None, None, path),
    };
    let field = match rest.first() {
        Some(Step::Key(field)) => field.as_str(),
        _ => key,
    };
    let entry = list
        .zip(index)
        .and_then(|(list, index)| file.get(list)?.get(index));
    let (identifier, prefix) = if list == Some(REQUIRED_POLICIES) {
        (
            entry.and_then(|entry| entry.get("policy")),
            "requiredPolicies.",
        )
    } else {
        (entry.and_then(|entry| entry.get("identifier")), "")
    };
    PackProblem::new(
        ProblemCode::DuplicateField,
        index.map(|index| index + 1),
        identifier.and_then(Value::as_str),
    )
    .in_field(&format!("{prefix}{field}"))
}

/// Reads the top object of a pack file. A file that is not a JSON object is malformed, and a key
/// any object in it repeats is refused by name rather than read as its last value.
pub(crate) fn read_object(text: &str) -> Result<Map<String, Value>, Vec<PackProblem>> {
    let malformed = |error: serde_json::Error| {
        vec![PackProblem::new(
            ProblemCode::MalformedFile,
            Some(error.line()),
            None,
        )]
    };
    let repeated = RefCell::new(Vec::new());
    let mut reader = serde_json::Deserializer::from_str(text);
    let value = Checked {
        path: Vec::new(),
        repeated: &repeated,
    }
    .deserialize(&mut reader)
    .map_err(malformed)?;
    reader.end().map_err(malformed)?;
    let Value::Object(object) = value else {
        return Err(vec![PackProblem::new(
            ProblemCode::MalformedFile,
            None,
            None,
        )]);
    };
    let repeated = repeated.into_inner();
    if repeated.is_empty() {
        Ok(object)
    } else {
        Err(repeated
            .iter()
            .map(|(path, key)| repeated_problem(&object, path, key))
            .collect())
    }
}

/// Reads a pack file. Every field must be one the file's format version names, with a value of
/// the right shape; only then are the requirements themselves checked.
pub(crate) fn parse_json(text: &str) -> Result<ValidPack, Vec<PackProblem>> {
    parse_object(read_object(text)?)
}

/// Reads a pack from the top object of its file.
pub(crate) fn parse_object(object: Map<String, Value>) -> Result<ValidPack, Vec<PackProblem>> {
    let version = match object.get("formatVersion") {
        None => Err(ProblemCode::MissingField),
        Some(value) if !Shape::Count.fits(value) => Err(ProblemCode::InvalidField),
        Some(value) => value
            .as_u64()
            .and_then(|version| u32::try_from(version).ok())
            .filter(|version| (1..=LATEST_FORMAT_VERSION).contains(version))
            .ok_or(ProblemCode::UnsupportedFormatVersion),
    }
    .map_err(|code| vec![PackProblem::new(code, None, None).in_field("formatVersion")])?;
    let top = Place {
        line: None,
        identifier: None,
        prefix: "",
    };
    let mut problems = field_problems(&object, PACK_FIELDS, version, top);
    if let Some(Value::Array(requirements)) = object.get("requirements") {
        for (index, requirement) in requirements.iter().enumerate() {
            let line = Some(index + 1);
            match requirement {
                Value::Object(requirement) => problems.extend(field_problems(
                    requirement,
                    REQUIREMENT_FIELDS,
                    version,
                    Place {
                        line,
                        identifier: requirement.get("identifier").and_then(Value::as_str),
                        prefix: "",
                    },
                )),
                _ => problems.push(
                    PackProblem::new(ProblemCode::InvalidField, line, None)
                        .in_field("requirements"),
                ),
            }
        }
    }
    if !problems.is_empty() {
        return Err(problems);
    }
    let file: PackFile = serde_json::from_value(Value::Object(object))
        .map_err(|_| vec![PackProblem::new(ProblemCode::MalformedFile, None, None)])?;
    validate(file, None)
}

/// Metadata an operator supplies next to a CSV of requirements.
pub(crate) struct CsvHeader {
    pub(crate) framework: String,
    pub(crate) name: String,
    pub(crate) edition: String,
    pub(crate) source_note: String,
    pub(crate) licence_note: String,
}

pub(crate) fn parse_csv(header: CsvHeader, text: &str) -> Result<ValidPack, Vec<PackProblem>> {
    let (rows, mut problems) = csv_rows(text, &CSV_HEADER);
    let mut requirements = Vec::new();
    let mut row_lines = Vec::new();
    for (line, fields) in rows {
        let [identifier, title, parent] = match <[String; 3]>::try_from(fields.clone()) {
            Ok(row) => row,
            Err(_) => match <[String; 2]>::try_from(fields) {
                Ok([identifier, title]) => [identifier, title, String::new()],
                Err(_) => {
                    problems.push(PackProblem::new(
                        ProblemCode::MalformedRow,
                        Some(line),
                        None,
                    ));
                    continue;
                }
            },
        };
        let parent = parent.trim();
        requirements.push(RequirementEntry {
            identifier: identifier.trim().to_owned(),
            title,
            parent: (!parent.is_empty()).then(|| parent.to_owned()),
            description: None,
            section: None,
            details: RequirementDetails::default(),
        });
        row_lines.push(line);
    }
    if !problems.is_empty() {
        return Err(problems);
    }
    validate(
        PackFile {
            format_version: FORMAT_VERSION,
            framework: header.framework,
            name: header.name,
            edition: header.edition,
            source_edition: None,
            source_note: header.source_note,
            licence_note: header.licence_note,
            legacy_framework: None,
            required_policies: None,
            requirements,
        },
        Some(&row_lines),
    )
}

/// Non-blank CSV rows with their 1-based line numbers, leaving out a leading row that names
/// the columns of `header`, plus a problem for each line that is not valid CSV.
pub(crate) fn csv_rows(
    text: &str,
    header: &[&str],
) -> (Vec<(usize, Vec<String>)>, Vec<PackProblem>) {
    let mut problems = Vec::new();
    let mut rows = Vec::new();
    let mut first = true;
    for (index, raw) in text.lines().enumerate() {
        let line = index + 1;
        let raw = raw.strip_suffix('\r').unwrap_or(raw);
        if raw.trim().is_empty() {
            continue;
        }
        let Some(fields) = split_csv_line(raw) else {
            problems.push(PackProblem::new(
                ProblemCode::MalformedRow,
                Some(line),
                None,
            ));
            continue;
        };
        if std::mem::take(&mut first) && is_header(&fields, header) {
            continue;
        }
        rows.push((line, fields));
    }
    (rows, problems)
}

/// True when the row names the leading columns of `header`, in order.
fn is_header(fields: &[String], header: &[&str]) -> bool {
    fields
        .iter()
        .map(|field| field.trim().to_ascii_lowercase())
        .eq(header
            .iter()
            .take(fields.len())
            .map(|name| (*name).to_owned()))
}

/// Splits one RFC 4180 line. Quoted fields may contain commas and doubled quotes,
/// but not line breaks.
fn split_csv_line(line: &str) -> Option<Vec<String>> {
    let mut fields = Vec::new();
    let mut chars = line.chars().peekable();
    loop {
        let mut field = String::new();
        if chars.peek() == Some(&'"') {
            chars.next();
            loop {
                match chars.next()? {
                    '"' if chars.peek() == Some(&'"') => {
                        chars.next();
                        field.push('"');
                    }
                    '"' => break,
                    character => field.push(character),
                }
            }
            match chars.next() {
                None => {
                    fields.push(field);
                    return Some(fields);
                }
                Some(',') => fields.push(field),
                Some(_) => return None,
            }
        } else {
            loop {
                match chars.next() {
                    None => {
                        fields.push(field);
                        return Some(fields);
                    }
                    Some(',') => break,
                    Some('"') => return None,
                    Some(character) => field.push(character),
                }
            }
            fields.push(field);
        }
    }
}

pub(crate) fn validate(
    mut file: PackFile,
    csv_lines: Option<&[usize]>,
) -> Result<ValidPack, Vec<PackProblem>> {
    let mut problems = Vec::new();
    let line_of = |index: usize| Some(csv_lines.map_or(index + 1, |lines| lines[index]));
    let pack_problem =
        |code: ProblemCode, field: &str| PackProblem::new(code, None, None).in_field(field);
    if !(1..=LATEST_FORMAT_VERSION).contains(&file.format_version) {
        problems.push(pack_problem(
            ProblemCode::UnsupportedFormatVersion,
            "formatVersion",
        ));
    }
    file.framework = file.framework.trim().to_ascii_lowercase();
    if !slug(&file.framework, IDENTIFIER_MAX) {
        problems.push(pack_problem(ProblemCode::InvalidFramework, "framework"));
    }
    file.edition = file.edition.trim().to_ascii_lowercase();
    if !slug(&file.edition, EDITION_MAX) {
        problems.push(pack_problem(ProblemCode::InvalidEdition, "edition"));
    }
    match text(&file.name, TITLE_MAX) {
        Some(name) => file.name = name,
        None => problems.push(pack_problem(ProblemCode::InvalidName, "name")),
    }
    if let Some(edition) = &file.source_edition {
        match text(edition, NOTE_MAX) {
            Some(value) => file.source_edition = Some(value),
            None => problems.push(pack_problem(ProblemCode::InvalidField, "sourceEdition")),
        }
    }
    for (field, note) in [
        ("sourceNote", &mut file.source_note),
        ("licenceNote", &mut file.licence_note),
    ] {
        match text(note, NOTE_MAX) {
            Some(value) => *note = value,
            None => problems.push(pack_problem(ProblemCode::InvalidNote, field)),
        }
    }
    if file
        .legacy_framework
        .as_deref()
        .is_some_and(|framework| !matches!(framework, "soc2" | "iso27001"))
    {
        problems.push(pack_problem(
            ProblemCode::UnknownLegacyFramework,
            "legacyFramework",
        ));
    }
    if file.requirements.is_empty() {
        problems.push(pack_problem(ProblemCode::NoRequirements, "requirements"));
    }

    let mut seen = HashSet::new();
    for (index, requirement) in file.requirements.iter_mut().enumerate() {
        let identifier = requirement.identifier.clone();
        let problem = |code: ProblemCode, field: &str| {
            PackProblem::new(code, line_of(index), Some(&identifier)).in_field(field)
        };
        if !identifier_shape(&identifier) {
            problems.push(problem(ProblemCode::InvalidIdentifier, "identifier"));
        } else if !seen.insert(identifier.clone()) {
            problems.push(problem(ProblemCode::DuplicateIdentifier, "identifier"));
        }
        if requirement.title.trim().is_empty() {
            problems.push(problem(ProblemCode::EmptyTitle, "title"));
        } else {
            match text(&requirement.title, TITLE_MAX) {
                Some(title) => requirement.title = title,
                None => problems.push(problem(ProblemCode::InvalidTitle, "title")),
            }
        }
        if let Some(description) = &requirement.description {
            match text(description, NOTE_MAX) {
                Some(value) => requirement.description = Some(value),
                None => problems.push(problem(ProblemCode::InvalidDescription, "description")),
            }
        }
        for (field, value) in requirement.details.texts() {
            if let Some(current) = value {
                match text(current, TITLE_MAX) {
                    Some(normalized) => *current = normalized,
                    None => problems.push(problem(ProblemCode::InvalidField, field)),
                }
            }
        }
        for (field, values) in requirement.details.lists() {
            for current in values.iter_mut().flatten() {
                match text(current, TITLE_MAX) {
                    Some(normalized) => *current = normalized,
                    None => {
                        problems.push(problem(ProblemCode::InvalidField, field));
                        break;
                    }
                }
            }
        }
    }

    let parents: HashMap<&str, Option<&str>> = file
        .requirements
        .iter()
        .map(|requirement| {
            (
                requirement.identifier.as_str(),
                requirement.parent.as_deref(),
            )
        })
        .collect();
    for (index, requirement) in file.requirements.iter().enumerate() {
        if let Some(parent) = requirement.parent.as_deref()
            && !parents.contains_key(parent)
        {
            problems.push(
                PackProblem::new(
                    ProblemCode::MissingParent,
                    line_of(index),
                    Some(&requirement.identifier),
                )
                .in_field("parent"),
            );
        }
    }
    detect_parent_cycles(&file.requirements, csv_lines, &mut problems);

    if !problems.is_empty() {
        return Err(problems);
    }
    let digest = digest(&file);
    Ok(ValidPack { file, digest })
}

/// Detects parent cycles in a single iterative linear pass (`O(N)` time and heap memory, zero
/// recursion), preserving the exact errors and file-order emission of per-requirement ancestor
/// walks (including nodes feeding into a downstream cycle and shadowed duplicate identifiers).
/// Returns the number of parent-edge steps performed so tests can verify strict linear work
/// without wall-clock timing bounds.
fn detect_parent_cycles(
    requirements: &[RequirementEntry],
    csv_lines: Option<&[usize]>,
    problems: &mut Vec<PackProblem>,
) -> usize {
    const UNVISITED: u8 = 0;
    const VISITING: u8 = 1;
    const ACYCLIC: u8 = 2;
    const CYCLIC: u8 = 3;

    let line_of = |index: usize| Some(csv_lines.map_or(index + 1, |lines| lines[index]));

    let mut id_to_idx: HashMap<&str, usize> = HashMap::with_capacity(requirements.len());
    let mut latest_parent: Vec<Option<&str>> = Vec::with_capacity(requirements.len());
    let mut has_duplicates = false;
    for requirement in requirements {
        if let Some(&idx) = id_to_idx.get(requirement.identifier.as_str()) {
            has_duplicates = true;
            latest_parent[idx] = requirement.parent.as_deref();
        } else {
            let idx = latest_parent.len();
            id_to_idx.insert(requirement.identifier.as_str(), idx);
            latest_parent.push(requirement.parent.as_deref());
        }
    }

    let node_count = latest_parent.len();
    let next: Vec<Option<usize>> = latest_parent
        .iter()
        .map(|parent| parent.and_then(|name| id_to_idx.get(name).copied()))
        .collect();

    let mut state = vec![UNVISITED; node_count];
    let mut path = Vec::new();
    let mut steps: usize = 0;
    for start in 0..node_count {
        if state[start] != UNVISITED {
            continue;
        }
        path.clear();
        let mut current = Some(start);
        let outcome = loop {
            let Some(node) = current else {
                break ACYCLIC;
            };
            match state[node] {
                UNVISITED => {
                    state[node] = VISITING;
                    path.push(node);
                    steps = steps.saturating_add(1);
                    current = next[node];
                }
                VISITING | CYCLIC => break CYCLIC,
                ACYCLIC => break ACYCLIC,
                _ => unreachable!(),
            }
        };
        for &node in &path {
            state[node] = outcome;
        }
    }

    // When duplicate identifiers exist, an earlier shadowed row (`id -> p`) can form a cycle via
    // `p`'s acyclic chain reaching `id` even though the final `id` entry is acyclic. An iterative
    // Euler tour over the acyclic forest answers ancestor queries in O(1) time.
    let (tin, tout) = if has_duplicates {
        let mut children: Vec<Vec<usize>> = vec![Vec::new(); node_count];
        let mut roots = Vec::new();
        for node in 0..node_count {
            if state[node] != ACYCLIC {
                continue;
            }
            if let Some(parent) = next[node] {
                children[parent].push(node);
            } else {
                roots.push(node);
            }
        }
        let mut tin = vec![0usize; node_count];
        let mut tout = vec![0usize; node_count];
        let mut timer = 0usize;
        let mut stack: Vec<(usize, bool)> = Vec::new();
        for root in roots {
            stack.push((root, false));
            while let Some((node, exiting)) = stack.pop() {
                if exiting {
                    tout[node] = timer;
                } else {
                    tin[node] = timer;
                    timer += 1;
                    steps = steps.saturating_add(1);
                    stack.push((node, true));
                    for &child in &children[node] {
                        stack.push((child, false));
                    }
                }
            }
        }
        (tin, tout)
    } else {
        (Vec::new(), Vec::new())
    };

    for (index, requirement) in requirements.iter().enumerate() {
        let Some(parent_str) = requirement.parent.as_deref() else {
            continue;
        };
        let id_idx = id_to_idx[requirement.identifier.as_str()];
        let is_cycle = if parent_str == requirement.identifier.as_str() {
            true
        } else if let Some(&parent_idx) = id_to_idx.get(parent_str) {
            match state[parent_idx] {
                CYCLIC => true,
                ACYCLIC => {
                    has_duplicates
                        && next[id_idx] != Some(parent_idx)
                        && state[id_idx] == ACYCLIC
                        && tin[id_idx] <= tin[parent_idx]
                        && tout[parent_idx] <= tout[id_idx]
                }
                _ => unreachable!(),
            }
        } else {
            false
        };
        if is_cycle {
            problems.push(
                PackProblem::new(
                    ProblemCode::ParentCycle,
                    line_of(index),
                    Some(&requirement.identifier),
                )
                .in_field("parent"),
            );
        }
    }

    steps
}

/// Content digest over the normalized pack, so identical imports are recognised
/// regardless of formatting or source format.
fn digest(file: &PackFile) -> String {
    let canonical = serde_json::to_vec(file).unwrap_or_default();
    sha256_hex(&canonical)
}

pub(crate) fn text(value: &str, maximum: usize) -> Option<String> {
    crate::validation::text(value, maximum).ok()
}

pub(super) fn slug(value: &str, maximum: usize) -> bool {
    value.len() <= maximum
        && value.split(['.', '_', '-']).all(|part| {
            !part.is_empty()
                && part
                    .bytes()
                    .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit())
        })
}

/// A source's own identifier, such as `AC-2(1)`, `164.308(a)(1)(i)` or `GOVERN 1.1`: parts joined
/// by `.`, `_` or `-`, each made of letters, digits, `(`, `)` and `&`, with single spaces between
/// words inside a part.
fn identifier_shape(value: &str) -> bool {
    value.len() <= IDENTIFIER_MAX
        && !value.contains("  ")
        && value.split(['.', '_', '-']).all(|part| {
            !part.is_empty()
                && part.trim() == part
                && part.bytes().all(|byte| {
                    byte.is_ascii_alphanumeric() || matches!(byte, b'(' | b')' | b'&' | b' ')
                })
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::framework_packs::catalogue;

    fn pack(requirements: &[(&str, &str, Option<&str>)]) -> PackFile {
        PackFile {
            format_version: FORMAT_VERSION,
            framework: "internal".into(),
            name: "Internal".into(),
            edition: "1".into(),
            source_edition: None,
            source_note: "Operator defined".into(),
            licence_note: "Internal use".into(),
            legacy_framework: None,
            required_policies: None,
            requirements: requirements
                .iter()
                .map(|(identifier, title, parent)| RequirementEntry {
                    identifier: (*identifier).into(),
                    title: (*title).into(),
                    parent: parent.map(Into::into),
                    description: None,
                    section: None,
                    details: RequirementDetails::default(),
                })
                .collect(),
        }
    }

    /// A problem as its rule, position, requirement or policy, and field.
    type Named = (ProblemCode, Option<usize>, Option<String>, Option<String>);

    fn named(result: Result<ValidPack, Vec<PackProblem>>) -> Vec<Named> {
        result
            .unwrap_err()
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

    /// A version 2 pack shaped like the framework research of 5 December 2026: every field its
    /// packs use, with the source's own edition, identifiers and values.
    const VERSION_2: &str = r#"{
        "formatVersion": 2,
        "framework": "eu-nis2",
        "name": "NIS2 Directive",
        "edition": "2022-2555-2024-2690",
        "sourceEdition": "2022-2555+2024-2690",
        "sourceNote": "Directive (EU) 2022/2555 and Implementing Regulation (EU) 2024/2690.",
        "licenceNote": "Official Journal of the European Union; reuse allowed.",
        "requirements": [
            {"identifier": "ART-21", "title": "Cybersecurity risk-management measures", "section": false,
             "appliesFrom": "2024-10-18", "entityScope": "essential_and_important"},
            {"identifier": "ART-21(2)(a)", "title": "Policies on risk analysis", "parent": "ART-21",
             "role": "provider,deployer", "riskClass": "important_class_i,important_class_ii",
             "amendedBy": "32026R1744", "amendedFrom": "2026-07-27",
             "appliesFromAnnexI": "2028-08-02", "effectiveMandatoryFrom": "2027-12-02"},
            {"identifier": "AC-2(1)", "title": "Automated account management", "kind": "control_enhancement",
             "baselines": ["moderate", "high"], "oscalId": "ac-2.1"},
            {"identifier": "164.308(a)(1)(i)", "title": "Security management process", "kind": "standard",
             "specificationType": "required", "description": "Implement policies to prevent security violations."},
            {"identifier": "GOVERN 1.1", "title": "Legal requirements are understood", "level": "L2",
             "criticalityLevel": "1,2,3", "maturityLevels": ["ML1", "ML2"]},
            {"identifier": "ART-79(2)&(4)", "title": "Procedure at national level", "baselines": []}
        ]
    }"#;

    #[test]
    fn version_2_keeps_every_field_the_source_gives() {
        let pack = parse_json(VERSION_2).unwrap_or_else(|problems| {
            panic!(
                "{}",
                problems
                    .iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>()
                    .join("; ")
            )
        });
        assert_eq!(pack.file.edition, "2022-2555-2024-2690");
        assert_eq!(
            pack.file.source_edition.as_deref(),
            Some("2022-2555+2024-2690")
        );
        // Every field the format names comes back out of the read pack: none is dropped.
        let written = serde_json::to_value(&pack.file).unwrap();
        let mut kept: HashSet<&str> = HashSet::new();
        for requirement in written["requirements"].as_array().unwrap() {
            kept.extend(requirement.as_object().unwrap().keys().map(String::as_str));
        }
        let named: HashSet<&str> = REQUIREMENT_FIELDS.iter().map(|field| field.name).collect();
        assert_eq!(kept, named);
        assert_eq!(written["sourceEdition"], "2022-2555+2024-2690");
        assert_eq!(written["requirements"][1]["role"], "provider,deployer");
        assert_eq!(written["requirements"][1]["amendedFrom"], "2026-07-27");
        assert_eq!(
            written["requirements"][2]["baselines"],
            serde_json::json!(["moderate", "high"])
        );
        assert_eq!(
            written["requirements"][5]["baselines"],
            serde_json::json!([])
        );
        // Reading the pack back gives the same pack; the details are part of its content.
        assert_eq!(
            parse_json(&written.to_string()).unwrap().digest,
            pack.digest
        );
        let mut plain = written.clone();
        plain["requirements"][1]
            .as_object_mut()
            .unwrap()
            .remove("role");
        assert_ne!(parse_json(&plain.to_string()).unwrap().digest, pack.digest);
    }

    #[test]
    fn a_refused_field_names_its_requirement_and_its_rule() {
        let version_2: serde_json::Value = serde_json::from_str(VERSION_2).unwrap();
        let refused = |edit: &dyn Fn(&mut serde_json::Value)| {
            let mut file = version_2.clone();
            edit(&mut file);
            named(parse_json(&file.to_string()))
        };
        let at = |code, line: usize, identifier: &str, field: &str| {
            (
                code,
                Some(line),
                Some(identifier.to_owned()),
                Some(field.to_owned()),
            )
        };
        assert_eq!(
            refused(&|file| file["requirements"][2]["note"] = "An extra field".into()),
            [at(ProblemCode::UnknownField, 3, "AC-2(1)", "note")]
        );
        assert_eq!(
            refused(&|file| file["baselineSummary"] = serde_json::json!({"low": 149})),
            [(
                ProblemCode::UnknownField,
                None,
                None,
                Some("baselineSummary".to_owned())
            )]
        );
        // A version 1 file cannot carry the fields version 2 added.
        assert_eq!(
            refused(&|file| {
                file["formatVersion"] = 1.into();
                file.as_object_mut().unwrap().remove("sourceEdition");
                file["requirements"] = serde_json::json!([
                    {"identifier": "ART-21", "title": "Measures", "appliesFrom": "2024-10-18"}
                ]);
            }),
            [at(
                ProblemCode::FieldNotInFormatVersion,
                1,
                "ART-21",
                "appliesFrom"
            )]
        );
        // A missing version, a version that is not a whole number and a version the format does
        // not have are three different problems.
        let version = |code| [(code, None, None, Some("formatVersion".to_owned()))];
        assert_eq!(
            refused(&|file| {
                file.as_object_mut().unwrap().remove("formatVersion");
            }),
            version(ProblemCode::MissingField)
        );
        for value in [
            serde_json::json!("2"),
            serde_json::Value::Null,
            serde_json::json!(2.5),
        ] {
            assert_eq!(
                refused(&|file| file["formatVersion"] = value.clone()),
                version(ProblemCode::InvalidField),
                "{value}"
            );
        }
        for value in [0, 3] {
            assert_eq!(
                refused(&|file| file["formatVersion"] = value.into()),
                version(ProblemCode::UnsupportedFormatVersion),
                "{value}"
            );
        }
        for (field, value) in [
            ("appliesFrom", serde_json::json!("18 October 2024")),
            ("appliesFrom", serde_json::json!("2024-1-5")),
            ("appliesFrom", serde_json::json!("+10000-01-01")),
            ("appliesFrom", serde_json::json!("-0001-01-01")),
            ("appliesFrom", serde_json::json!("0000-01-01")),
            ("appliesFrom", serde_json::json!("2024-02-30")),
            ("amendedFrom", serde_json::json!(" 2026-07-27")),
            ("section", serde_json::json!("no")),
            ("baselines", serde_json::json!("low")),
            ("title", serde_json::json!(5)),
            ("role", serde_json::json!("  ")),
        ] {
            assert_eq!(
                refused(&|file| file["requirements"][0][field] = value.clone()),
                [at(ProblemCode::InvalidField, 1, "ART-21", field)],
                "{field} {value}"
            );
        }
        assert_eq!(
            refused(&|file| {
                file["requirements"][3]
                    .as_object_mut()
                    .unwrap()
                    .remove("title");
            }),
            [at(
                ProblemCode::MissingField,
                4,
                "164.308(a)(1)(i)",
                "title"
            )]
        );
        // The title limit stands: a source title longer than it is refused by name.
        assert_eq!(
            refused(&|file| file["requirements"][4]["title"] = "x".repeat(TITLE_MAX + 1).into()),
            [at(ProblemCode::InvalidTitle, 5, "GOVERN 1.1", "title")]
        );
        assert_eq!(
            refused(&|file| file["edition"] = "2.0 (NIST CSWP 29)".into()),
            [(
                ProblemCode::InvalidEdition,
                None,
                None,
                Some("edition".to_owned())
            )]
        );
    }

    #[test]
    fn a_source_identifier_keeps_its_parentheses_spaces_and_ampersands() {
        let identifiers = [
            "AC-2(1)",
            "164.308(a)(1)(i)",
            "GOVERN 1.1",
            "ART-79(2)&(4)",
            "CIV-1798.100(a)-(b)",
        ];
        let rows: Vec<(&str, &str, Option<&str>)> = identifiers
            .iter()
            .map(|identifier| (*identifier, "Requirement", None))
            .collect();
        assert!(validate(pack(&rows), None).is_ok());
        for identifier in [" A", "A ", "A  B", "A -B", "A-", "A..B", "A/B", "A,B"] {
            assert_eq!(
                named(validate(pack(&[(identifier, "One", None)]), None)),
                [(
                    ProblemCode::InvalidIdentifier,
                    Some(1),
                    Some(identifier.to_owned()),
                    Some("identifier".to_owned())
                )],
                "{identifier}"
            );
        }
    }

    #[test]
    fn a_parent_marked_as_a_requirement_is_mappable_and_a_section_is_not() {
        let file = serde_json::json!({
            "formatVersion": 2, "framework": "nist-sp-800-53", "name": "NIST SP 800-53",
            "edition": "r5", "sourceNote": "NIST", "licenceNote": "Public domain",
            "requirements": [
                {"identifier": "AC", "title": "Access control"},
                {"identifier": "AC-2", "title": "Account management", "parent": "AC", "section": false},
                {"identifier": "AC-2(1)", "title": "Automated account management", "parent": "AC-2"},
                {"identifier": "AT", "title": "Awareness and training", "section": true},
                {"identifier": "AT-2", "title": "Literacy training", "parent": "AT"},
                {"identifier": "AU", "title": "Audit and accountability", "section": true}
            ]
        });
        let pack = parse_json(&file.to_string()).unwrap();
        // `AU` has no requirement under it: only its mark makes it a section.
        assert_eq!(pack.mappable(), HashSet::from(["AC-2", "AC-2(1)", "AT-2"]));
        assert_eq!(pack.requirement_count(), 3);
    }

    #[test]
    fn a_field_named_twice_is_refused_by_name_not_read_as_its_last_value() {
        let repeat = |old: &str, new: &str| {
            assert_eq!(VERSION_2.matches(old).count(), 1, "{old}");
            named(parse_json(&VERSION_2.replacen(old, new, 1)))
        };
        assert_eq!(
            repeat(
                r#""name": "NIS2 Directive","#,
                r#""name": "NIS2 Directive", "name": "NIS2","#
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
                r#""oscalId": "ac-2.1""#,
                r#""section": true, "section": false, "oscalId": "ac-2.1""#
            ),
            [(
                ProblemCode::DuplicateField,
                Some(3),
                Some("AC-2(1)".to_owned()),
                Some("section".to_owned())
            )]
        );
        // A repeat inside a value names the field that holds it.
        assert_eq!(
            repeat(
                r#""baselines": []"#,
                r#""baselines": [], "role": {"a": 1, "a": 2}"#
            ),
            [(
                ProblemCode::DuplicateField,
                Some(6),
                Some("ART-79(2)&(4)".to_owned()),
                Some("role".to_owned())
            )]
        );
    }

    fn codes(result: Result<ValidPack, Vec<PackProblem>>) -> Vec<(ProblemCode, Option<String>)> {
        result
            .unwrap_err()
            .into_iter()
            .map(|problem| (problem.code, problem.identifier))
            .collect()
    }

    #[test]
    fn every_shipped_pack_loads() {
        let packs = catalogue::all();
        assert_eq!(packs.len(), 27);
        let iso = packs
            .iter()
            .find(|pack| pack.file.framework == "iso-iec-27001")
            .unwrap();
        let annex = iso
            .file
            .requirements
            .iter()
            .filter(|requirement| {
                requirement.identifier.starts_with("A.")
                    && requirement.identifier.matches('.').count() == 2
            })
            .count();
        assert_eq!(annex, 93);
        let soc2 = packs
            .iter()
            .find(|pack| pack.file.framework == "aicpa-soc2-security")
            .unwrap();
        assert_eq!(
            soc2.file
                .requirements
                .iter()
                .filter(|requirement| requirement.parent.is_some())
                .count(),
            33
        );
    }

    #[test]
    fn duplicate_missing_parent_and_cycle_name_the_identifier() {
        assert_eq!(
            codes(validate(
                pack(&[("A", "One", None), ("A", "Two", None)]),
                None
            )),
            [(ProblemCode::DuplicateIdentifier, Some("A".into()))]
        );
        assert_eq!(
            codes(validate(pack(&[("A", "One", Some("Z"))]), None)),
            [(ProblemCode::MissingParent, Some("A".into()))]
        );
        let cycle = codes(validate(
            pack(&[("A", "One", Some("B")), ("B", "Two", Some("A"))]),
            None,
        ));
        assert_eq!(
            cycle,
            [
                (ProblemCode::ParentCycle, Some("A".into())),
                (ProblemCode::ParentCycle, Some("B".into()))
            ]
        );
        assert_eq!(
            codes(validate(pack(&[("A", "One", Some("A"))]), None)),
            [(ProblemCode::ParentCycle, Some("A".into()))]
        );
        assert_eq!(
            codes(validate(pack(&[("A", "  ", None)]), None)),
            [(ProblemCode::EmptyTitle, Some("A".into()))]
        );
        assert_eq!(
            codes(validate(pack(&[]), None)),
            [(ProblemCode::NoRequirements, None)]
        );
    }

    fn header() -> CsvHeader {
        CsvHeader {
            framework: "Internal".into(),
            name: "Internal".into(),
            edition: "2026".into(),
            source_note: "Operator defined".into(),
            licence_note: "Internal use".into(),
        }
    }

    #[test]
    fn csv_reports_problems_by_line() {
        let text = "identifier,title,parent\nR1,Root,\nR2,\"Child, quoted\",R1\nR3,Broken\"quote,\nR4,Orphan,R9\n";
        let problems = parse_csv(header(), text).unwrap_err();
        assert_eq!(
            problems,
            [PackProblem::new(ProblemCode::MalformedRow, Some(4), None)]
        );
        let problems = parse_csv(
            header(),
            "identifier,title,parent\nR1,Root,\n\nR4,Orphan,R9\n",
        )
        .unwrap_err();
        assert_eq!(
            problems,
            [
                PackProblem::new(ProblemCode::MissingParent, Some(4), Some("R4"))
                    .in_field("parent")
            ]
        );
    }

    #[test]
    fn requirement_count_leaves_out_sections() {
        let pack = parse_csv(header(), "S,Section\nS.1,One,S\nS.2,Two,S\nT,Top\n").unwrap();
        assert_eq!(pack.file.requirements.len(), 4);
        assert_eq!(pack.requirement_count(), 3);
        let iso = catalogue::all()
            .iter()
            .find(|pack| pack.file.framework == "iso-iec-27001")
            .unwrap();
        assert!(iso.requirement_count() < iso.file.requirements.len() as i64);
    }

    #[test]
    fn csv_and_json_with_the_same_content_share_a_digest() {
        let csv = parse_csv(header(), "R1,Root\nR2,\"Child, quoted\",R1\n").unwrap();
        assert_eq!(csv.file.framework, "internal");
        assert_eq!(csv.file.requirements[1].title, "Child, quoted");
        let json = serde_json::to_string(&csv.file).unwrap();
        assert_eq!(parse_json(&json).unwrap().digest, csv.digest);
    }

    /// Naive per-requirement ancestor walk used only as a small-graph parity oracle.
    fn reference_parent_cycles(
        requirements: &[RequirementEntry],
        csv_lines: Option<&[usize]>,
    ) -> Vec<PackProblem> {
        let line_of = |index: usize| Some(csv_lines.map_or(index + 1, |lines| lines[index]));
        let parents: HashMap<&str, Option<&str>> = requirements
            .iter()
            .map(|req| (req.identifier.as_str(), req.parent.as_deref()))
            .collect();
        let mut problems = Vec::new();
        for (index, requirement) in requirements.iter().enumerate() {
            let mut visited = HashSet::from([requirement.identifier.as_str()]);
            let mut current = requirement.parent.as_deref();
            while let Some(parent) = current {
                if !visited.insert(parent) {
                    problems.push(
                        PackProblem::new(
                            ProblemCode::ParentCycle,
                            line_of(index),
                            Some(&requirement.identifier),
                        )
                        .in_field("parent"),
                    );
                    break;
                }
                current = parents.get(parent).copied().flatten();
            }
        }
        problems
    }

    fn chained_entries(count: usize, close_loop: bool) -> Vec<RequirementEntry> {
        (0..count)
            .map(|i| RequirementEntry {
                identifier: format!("R{i}"),
                title: format!("Requirement {i}"),
                parent: if i == 0 {
                    close_loop.then(|| format!("R{}", count - 1))
                } else {
                    Some(format!("R{}", i - 1))
                },
                description: None,
                section: None,
                details: RequirementDetails::default(),
            })
            .collect()
    }

    #[test]
    fn chained_requirements_validate_in_linear_steps() {
        let chain_1k = chained_entries(1_000, false);
        let mut problems_1k = Vec::new();
        let steps_1k = detect_parent_cycles(&chain_1k, None, &mut problems_1k);
        assert!(problems_1k.is_empty());
        assert!(steps_1k <= chain_1k.len(), "steps_1k={steps_1k}");

        // 8,000 chained requirements (185 KiB CSV, reproducing the A6-02 fuzz trigger).
        let chain_8k = chained_entries(8_000, false);
        let mut problems_8k = Vec::new();
        let steps_8k = detect_parent_cycles(&chain_8k, None, &mut problems_8k);
        assert!(problems_8k.is_empty());
        assert!(steps_8k <= chain_8k.len(), "steps_8k={steps_8k}");
        // 8x chain length must scale linearly (~8x steps), never quadratically (~64x steps).
        assert!(
            steps_8k <= steps_1k * 9,
            "cycle check grew super-linearly: 1k={steps_1k}, 8k={steps_8k}"
        );

        // Full CSV parse of 8,000 chained requirements succeeds cleanly.
        let mut csv = String::from("identifier,title,parent\nR0,Requirement 0,\n");
        for i in 1..8_000 {
            csv.push_str(&format!("R{i},Requirement {i},R{}\n", i - 1));
        }
        let parsed = parse_csv(header(), &csv).unwrap();
        assert_eq!(parsed.file.requirements.len(), 8_000);
        assert_eq!(parsed.requirement_count(), 1);

        // 8,000-node cycle reports every node in exact file order in linear steps.
        let cyclic_8k = chained_entries(8_000, true);
        let mut cyclic_problems = Vec::new();
        let cyclic_steps = detect_parent_cycles(&cyclic_8k, None, &mut cyclic_problems);
        assert!(
            cyclic_steps <= cyclic_8k.len(),
            "cyclic_steps={cyclic_steps}"
        );
        assert_eq!(cyclic_problems.len(), 8_000);
        assert_eq!(cyclic_problems[0].line, Some(1));
        assert_eq!(cyclic_problems[0].identifier.as_deref(), Some("R0"));
        assert_eq!(cyclic_problems[7_999].line, Some(8_000));
        assert_eq!(cyclic_problems[7_999].identifier.as_deref(), Some("R7999"));

        // Exact parity with the reference per-node walk on tricky graphs: self-loops,
        // lollipops feeding into downstream cycles, missing parents, and shadowed duplicates.
        type GraphRow<'a> = (&'a str, Option<&'a str>);
        type GraphCase<'a> = (&'a str, &'a [GraphRow<'a>]);
        let cases: &[GraphCase<'_>] = &[
            ("self_loop", &[("A", Some("A"))]),
            ("two_cycle", &[("A", Some("B")), ("B", Some("A"))]),
            (
                "lollipop_into_cycle",
                &[
                    ("L1", Some("L2")),
                    ("L2", Some("C1")),
                    ("C1", Some("C2")),
                    ("C2", Some("C1")),
                    ("OK", Some("ROOT")),
                    ("ROOT", None),
                ],
            ),
            (
                "missing_parent_and_cycle",
                &[
                    ("M1", Some("MISSING")),
                    ("M2", Some("M1")),
                    ("X", Some("Y")),
                    ("Y", Some("X")),
                ],
            ),
            (
                "shadowed_duplicate_cycle",
                &[("A", Some("B")), ("B", Some("A")), ("A", None)],
            ),
            (
                "shadowed_duplicate_acyclic",
                &[("A", Some("C")), ("B", Some("A")), ("A", None), ("C", None)],
            ),
            (
                "shadowed_duplicate_deep_chain",
                &[
                    ("A", Some("D")),
                    ("D", Some("C")),
                    ("C", Some("B")),
                    ("B", Some("A")),
                    ("A", None),
                ],
            ),
        ];
        for &(label, rows) in cases {
            let entries: Vec<RequirementEntry> = rows
                .iter()
                .map(|(id, parent)| RequirementEntry {
                    identifier: (*id).into(),
                    title: "T".into(),
                    parent: parent.map(Into::into),
                    description: None,
                    section: None,
                    details: RequirementDetails::default(),
                })
                .collect();
            let lines: Vec<usize> = (0..entries.len()).map(|i| (i + 1) * 3).collect();
            let mut actual = Vec::new();
            let steps = detect_parent_cycles(&entries, Some(&lines), &mut actual);
            let expected = reference_parent_cycles(&entries, Some(&lines));
            assert_eq!(actual, expected, "parity mismatch on {label}");
            assert!(
                steps <= entries.len() * 2,
                "{label}: expected linear steps, got {steps}"
            );
        }

        // Many shadowed duplicates pointing into a deep chain must also stay linear.
        let mut dup_chain = Vec::with_capacity(8_001);
        for _ in 0..4_000 {
            dup_chain.push(RequirementEntry {
                identifier: "DUP".into(),
                title: "Shadowed".into(),
                parent: Some("C3999".into()),
                description: None,
                section: None,
                details: RequirementDetails::default(),
            });
        }
        dup_chain.push(RequirementEntry {
            identifier: "DUP".into(),
            title: "Final".into(),
            parent: None,
            description: None,
            section: None,
            details: RequirementDetails::default(),
        });
        for i in 0..4_000 {
            dup_chain.push(RequirementEntry {
                identifier: format!("C{i}"),
                title: "Chain".into(),
                parent: Some(if i == 0 {
                    "DUP".into()
                } else {
                    format!("C{}", i - 1)
                }),
                description: None,
                section: None,
                details: RequirementDetails::default(),
            });
        }
        let mut dup_problems = Vec::new();
        let dup_steps = detect_parent_cycles(&dup_chain, None, &mut dup_problems);
        assert_eq!(dup_problems.len(), 4_000);
        assert!(
            dup_steps <= dup_chain.len() * 2,
            "shadowed duplicate chain grew super-linearly: steps={dup_steps}"
        );
    }
}
