//! The shipped vendor review question set: validated at API startup against the starter control
//! library and `tiering.json`, and served per vendor with tier and condition filtering applied.
//! Defaults live in `apps/api/vendor-review-questions/questions.json`; see
//! `docs/vendor-register.md`.

use std::{
    collections::{BTreeMap, BTreeSet, HashMap, HashSet},
    io,
    sync::OnceLock,
};

use axum::{
    Json,
    extract::{Path, Query, State, rejection::QueryRejection},
    http::HeaderMap,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sqlx::FromRow;
use utoipa::ToSchema;

use super::{DataShared, ExaminedKind, Tier, tiering};
use crate::{
    ApiError, AppError, AppState, ErrorCode,
    access::{self, Member},
    control_register::starter_controls::library,
    errors::{self, conflict, invalid, not_found},
    limits::TITLE_MAX,
    validation::positive_id,
};

const SHIPPED: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../vendor-review-questions/questions.json"
));
const FORMAT_VERSION: u32 = 1;

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub(crate) enum AnswerType {
    ShortText,
    YesNo,
    YesNoNa,
    SingleChoice,
    MultiChoice,
    Date,
    DocumentOrUrl,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct QuestionOption {
    id: String,
    label: String,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub(crate) enum ConditionOperator {
    Eq,
    In,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[serde(untagged)]
pub(crate) enum ConditionValue {
    Single(String),
    List(Vec<String>),
}

impl ConditionValue {
    fn values(&self, operator: ConditionOperator) -> Option<Vec<&str>> {
        match (operator, self) {
            (ConditionOperator::Eq, Self::Single(value)) if !value.trim().is_empty() => {
                Some(vec![value.as_str()])
            }
            (ConditionOperator::In, Self::List(values))
                if !values.is_empty() && values.iter().all(|value| !value.trim().is_empty()) =>
            {
                Some(values.iter().map(String::as_str).collect())
            }
            _ => None,
        }
    }

    fn matches(&self, operator: ConditionOperator, actual: &str) -> bool {
        match (operator, self) {
            (ConditionOperator::Eq, Self::Single(expected)) => actual == expected,
            (ConditionOperator::In, Self::List(expected)) => {
                expected.iter().any(|value| value == actual)
            }
            _ => false,
        }
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct QuestionCondition {
    field: String,
    operator: ConditionOperator,
    value: ConditionValue,
    note: String,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct QuestionSource {
    title: String,
    url: String,
    date_read: String,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct QuestionDomain {
    id: String,
    title: String,
    description: String,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct ReviewQuestion {
    id: String,
    domain: String,
    text: String,
    answer_type: AnswerType,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    options: Vec<QuestionOption>,
    required_for_tiers: Vec<Tier>,
    #[schema(required = true)]
    conditional_on: Option<QuestionCondition>,
    evidence_expected: String,
    finding_trigger: String,
    /// Concise finding title prefilled when this question triggers a finding.
    #[serde(default)]
    #[schema(required = false)]
    finding_title: String,
    starter_controls: Vec<String>,
    framework_requirements: BTreeMap<String, Vec<String>>,
    sources: Vec<QuestionSource>,
}

impl ReviewQuestion {
    pub(super) fn id(&self) -> &str {
        &self.id
    }

    pub(super) fn answer_type(&self) -> AnswerType {
        self.answer_type
    }

    pub(super) fn has_option(&self, id: &str) -> bool {
        self.options.iter().any(|option| option.id == id)
    }
}

/// The vendor review question set as shipped.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct QuestionSet {
    format_version: u32,
    generated_on: String,
    tiering_rule_version: u32,
    source_note: String,
    licence_note: String,
    domains: Vec<QuestionDomain>,
    questions: Vec<ReviewQuestion>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct VendorReviewQuestionsResponse {
    access: Member,
    vendor_id: String,
    tier: Tier,
    data_shared: DataShared,
    /// Required review evidence kinds for this vendor's tier, from `tiering.json`.
    review_must_examine_one_of: Vec<ExaminedKind>,
    source_note: String,
    licence_note: String,
    domains: Vec<QuestionDomain>,
    questions: Vec<ReviewQuestion>,
}

#[derive(Deserialize)]
pub struct ReviewQuestionsQuery {
    answers: Option<String>,
}

#[derive(FromRow)]
struct VendorReviewScope {
    data_shared: DataShared,
    tier: Option<Tier>,
    #[sqlx(json(nullable))]
    tier_answers: Option<BTreeMap<String, String>>,
}

fn data_shared_key(shared: DataShared) -> &'static str {
    match shared {
        DataShared::None => "none",
        DataShared::Internal => "internal",
        DataShared::Personal => "personal",
        DataShared::SpecialCategory => "special_category",
    }
}

fn valid_data_shared_key(value: &str) -> bool {
    matches!(value, "none" | "internal" | "personal" | "special_category")
}

fn valid_answer_value(question: &ReviewQuestion, value: &str) -> bool {
    match question.answer_type {
        AnswerType::YesNo => matches!(value, "yes" | "no"),
        AnswerType::YesNoNa => matches!(value, "yes" | "no" | "na"),
        AnswerType::SingleChoice | AnswerType::MultiChoice => {
            question.options.iter().any(|option| option.id == value)
        }
        AnswerType::ShortText | AnswerType::Date | AnswerType::DocumentOrUrl => {
            !value.trim().is_empty() && !value.chars().any(char::is_control)
        }
    }
}

fn condition_allows(
    condition: Option<&QuestionCondition>,
    data_shared: DataShared,
    tier_answers: Option<&BTreeMap<String, String>>,
    answers: &BTreeMap<String, String>,
    included_ids: &HashSet<&str>,
) -> bool {
    let Some(condition) = condition else {
        return true;
    };
    if condition.field == "dataShared" {
        return condition
            .value
            .matches(condition.operator, data_shared_key(data_shared));
    }
    if let Some(tier_question) = condition.field.strip_prefix("tierAnswers.") {
        return match tier_answers.and_then(|map| map.get(tier_question)) {
            Some(answer) => condition.value.matches(condition.operator, answer),
            None => true,
        };
    }
    if let Some(question_id) = condition.field.strip_prefix("answers.") {
        if !included_ids.contains(question_id) {
            return false;
        }
        return match answers.get(question_id) {
            Some(answer) => condition.value.matches(condition.operator, answer),
            None => true,
        };
    }
    false
}

impl QuestionSet {
    pub(super) fn question(&self, id: &str) -> Option<&ReviewQuestion> {
        self.questions.iter().find(|question| question.id == id)
    }

    /// The domains and questions for one vendor: those asked in its tier whose condition holds.
    /// A condition on `dataShared` or `tierAnswers` is always settled by what the vendor stores. A
    /// condition on an earlier answer is settled only for an answer in `answers`; without one the
    /// question stays in the list, and its `conditionalOn` says what it waits for. A question
    /// whose earlier question is left out is left out too.
    pub(crate) fn for_vendor(
        &self,
        tier: Tier,
        data_shared: DataShared,
        tier_answers: Option<&BTreeMap<String, String>>,
        answers: &BTreeMap<String, String>,
    ) -> (Vec<QuestionDomain>, Vec<ReviewQuestion>) {
        let mut included_ids = HashSet::new();
        let mut questions = Vec::new();
        for question in &self.questions {
            if !question.required_for_tiers.contains(&tier) {
                continue;
            }
            if !condition_allows(
                question.conditional_on.as_ref(),
                data_shared,
                tier_answers,
                answers,
                &included_ids,
            ) {
                continue;
            }
            included_ids.insert(question.id.as_str());
            questions.push(question.clone());
        }
        let used_domains: HashSet<&str> = questions
            .iter()
            .map(|question| question.domain.as_str())
            .collect();
        let domains = self
            .domains
            .iter()
            .filter(|domain| used_domains.contains(domain.id.as_str()))
            .cloned()
            .collect();
        (domains, questions)
    }

    fn parse_answers(&self, raw: Option<&str>) -> Result<BTreeMap<String, String>, AppError> {
        let mut parsed = BTreeMap::new();
        let Some(raw) = raw.map(str::trim).filter(|raw| !raw.is_empty()) else {
            return Ok(parsed);
        };
        for pair in raw.split(',') {
            let (id, value) = pair.split_once(':').ok_or_else(invalid)?;
            let id = id.trim();
            let value = value.trim();
            let question = self
                .questions
                .iter()
                .find(|question| question.id == id)
                .ok_or_else(invalid)?;
            if !valid_answer_value(question, value) {
                return Err(invalid());
            }
            if parsed.insert(id.to_owned(), value.to_owned()).is_some() {
                return Err(invalid());
            }
        }
        Ok(parsed)
    }
}

/// The questions that do not fit the schema, each named by its id: serde alone reports an unknown
/// tier or field with a line and column, which does not say which question to fix.
fn malformed_questions(raw: &Value) -> Vec<String> {
    let Some(questions) = raw.get("questions").and_then(Value::as_array) else {
        return Vec::new();
    };
    questions
        .iter()
        .filter_map(|question| {
            let error = ReviewQuestion::deserialize(question).err()?;
            let id = question
                .get("id")
                .and_then(Value::as_str)
                .unwrap_or("(no id)");
            Some(format!("question '{id}': {error}"))
        })
        .collect()
}

fn parse(source: &str) -> Result<QuestionSet, Vec<String>> {
    let raw: Value =
        serde_json::from_str(source).map_err(|error| vec![format!("malformed: {error}")])?;
    let malformed = malformed_questions(&raw);
    if !malformed.is_empty() {
        return Err(malformed);
    }
    let set: QuestionSet =
        serde_json::from_value(raw).map_err(|error| vec![format!("malformed: {error}")])?;
    let tiering = tiering::shipped()
        .as_ref()
        .map_err(|error| vec![format!("vendor tiering rule unavailable: {error}")])?;
    let library = library::require_valid()
        .map_err(|error| vec![format!("starter control library unavailable: {error}")])?;
    validate(set, tiering, library)
}

fn validate(
    set: QuestionSet,
    tiering: &tiering::Tiering,
    library: &library::Library,
) -> Result<QuestionSet, Vec<String>> {
    let mut problems = Vec::new();

    if set.format_version != FORMAT_VERSION {
        problems.push(format!("formatVersion must be {FORMAT_VERSION}"));
    }
    if set.tiering_rule_version != tiering.format_version() {
        problems.push(format!(
            "tieringRuleVersion must match tiering.json ({})",
            tiering.format_version()
        ));
    }
    if set.source_note.trim().is_empty() || set.licence_note.trim().is_empty() {
        problems.push("sourceNote and licenceNote must not be empty".to_owned());
    }

    let mut domain_ids = HashSet::new();
    if set.domains.is_empty() {
        problems.push("domains must not be empty".to_owned());
    }
    for domain in &set.domains {
        if domain.id.trim().is_empty() || !domain_ids.insert(domain.id.as_str()) {
            problems.push(format!("domain '{}': empty or duplicate id", domain.id));
        }
        if domain.title.trim().is_empty() || domain.description.trim().is_empty() {
            problems.push(format!(
                "domain '{}': title and description must not be empty",
                domain.id
            ));
        }
    }

    if set.questions.is_empty() {
        problems.push("questions must not be empty".to_owned());
    }

    let mut seen_questions: HashMap<&str, &ReviewQuestion> = HashMap::new();
    for question in &set.questions {
        let id = question.id.as_str();
        if id.trim().is_empty() || seen_questions.contains_key(id) {
            problems.push(format!("question '{id}': empty or duplicate id"));
        }
        if !domain_ids.contains(question.domain.as_str()) {
            problems.push(format!(
                "question '{id}': unknown domain '{}'",
                question.domain
            ));
        }
        if question.text.trim().is_empty()
            || question.evidence_expected.trim().is_empty()
            || question.finding_trigger.trim().is_empty()
            || question.finding_title.trim().is_empty()
        {
            problems.push(format!(
                "question '{id}': text, evidenceExpected, findingTrigger and findingTitle must not be empty"
            ));
        }
        if question.finding_title.chars().count() > TITLE_MAX {
            problems.push(format!(
                "question '{id}': findingTitle must be at most {TITLE_MAX} characters"
            ));
        }
        if question.sources.is_empty()
            || question.sources.iter().any(|source| {
                source.title.trim().is_empty()
                    || source.url.trim().is_empty()
                    || source.date_read.trim().is_empty()
            })
        {
            problems.push(format!(
                "question '{id}': every question needs valid sources"
            ));
        }

        if question.required_for_tiers.is_empty() {
            problems.push(format!(
                "question '{id}': requiredForTiers must not be empty"
            ));
        }
        let mut seen_tiers = BTreeSet::new();
        for tier in &question.required_for_tiers {
            if !seen_tiers.insert(*tier) {
                problems.push(format!("question '{id}': duplicate tier {tier:?}"));
            }
        }

        validate_options(question, &mut problems);
        validate_starter_controls(question, library, &mut problems);
        validate_condition(question, tiering, &seen_questions, &mut problems);

        seen_questions.insert(id, question);
    }

    if problems.is_empty() {
        Ok(set)
    } else {
        Err(problems)
    }
}

fn validate_options(question: &ReviewQuestion, problems: &mut Vec<String>) {
    let id = question.id.as_str();
    let expects_options = matches!(
        question.answer_type,
        AnswerType::SingleChoice | AnswerType::MultiChoice
    );
    if expects_options {
        if question.options.is_empty() {
            problems.push(format!("question '{id}': choice question needs options"));
        }
        let mut seen_options = HashSet::new();
        for option in &question.options {
            if option.id.trim().is_empty()
                || option.label.trim().is_empty()
                || !seen_options.insert(option.id.as_str())
            {
                problems.push(format!(
                    "question '{id}': invalid or duplicate option '{}'",
                    option.id
                ));
            }
        }
    } else if !question.options.is_empty() {
        problems.push(format!(
            "question '{id}': non-choice question must not define options"
        ));
    }
}

fn validate_starter_controls(
    question: &ReviewQuestion,
    library: &library::Library,
    problems: &mut Vec<String>,
) {
    let id = question.id.as_str();
    if question.starter_controls.is_empty() {
        problems.push(format!(
            "question '{id}': starterControls must not be empty"
        ));
    }
    let mut seen_controls = HashSet::new();
    for control_id in &question.starter_controls {
        if !seen_controls.insert(control_id.as_str()) {
            problems.push(format!(
                "question '{id}': duplicate starter control '{control_id}'"
            ));
        }
        if library.entry(control_id).is_none() {
            problems.push(format!(
                "question '{id}': unknown starter control '{control_id}'"
            ));
        }
    }
}

fn validate_condition(
    question: &ReviewQuestion,
    tiering: &tiering::Tiering,
    earlier: &HashMap<&str, &ReviewQuestion>,
    problems: &mut Vec<String>,
) {
    let id = question.id.as_str();
    let Some(condition) = &question.conditional_on else {
        return;
    };
    if condition.note.trim().is_empty() {
        problems.push(format!("question '{id}': condition note must not be empty"));
    }
    let Some(values) = condition.value.values(condition.operator) else {
        problems.push(format!(
            "question '{id}': condition value does not match operator"
        ));
        return;
    };

    if condition.field == "dataShared" {
        for value in values {
            if !valid_data_shared_key(value) {
                problems.push(format!(
                    "question '{id}': unknown dataShared value '{value}'"
                ));
            }
        }
    } else if let Some(tier_question) = condition.field.strip_prefix("tierAnswers.") {
        for value in values {
            if !tiering.has_question_option(tier_question, value) {
                problems.push(format!(
                    "question '{id}': unknown tierAnswers reference '{tier_question}={value}'"
                ));
            }
        }
    } else if let Some(target_id) = condition.field.strip_prefix("answers.") {
        let Some(target) = earlier.get(target_id) else {
            problems.push(format!(
                "question '{id}': condition references missing or non-earlier question '{target_id}'"
            ));
            return;
        };
        for tier in &question.required_for_tiers {
            if !target.required_for_tiers.contains(tier) {
                problems.push(format!(
                    "question '{id}': gate question '{target_id}' does not apply to tier {tier:?}"
                ));
            }
        }
        for value in values {
            if !valid_answer_value(target, value) {
                problems.push(format!(
                    "question '{id}': invalid answer '{value}' for gate question '{target_id}'"
                ));
            }
        }
    } else {
        problems.push(format!(
            "question '{id}': unsupported condition field '{}'",
            condition.field
        ));
    }
}

fn loaded() -> &'static Result<QuestionSet, Vec<String>> {
    static QUESTIONS: OnceLock<Result<QuestionSet, Vec<String>>> = OnceLock::new();
    QUESTIONS.get_or_init(|| parse(SHIPPED))
}

fn startup_check(loaded: &Result<QuestionSet, Vec<String>>) -> io::Result<()> {
    match loaded {
        Ok(_) => Ok(()),
        Err(problems) => Err(io::Error::other(format!(
            "vendor review question set is invalid: {}",
            problems.join("; ")
        ))),
    }
}

/// Validates the shipped vendor review question set before the server starts.
pub fn require_valid() -> io::Result<()> {
    startup_check(loaded())
}

pub(super) fn shipped() -> Result<&'static QuestionSet, AppError> {
    loaded()
        .as_ref()
        .map_err(|_| AppError::internal(ErrorCode::VendorReviewQuestionsUnavailable))
}

#[utoipa::path(
    get,
    path = "/api/vendors/{id}/review-questions",
    operation_id = "getVendorReviewQuestions",
    params(
        ("id" = String, Path, description = "Vendor ID"),
        ("answers" = Option<String>, Query, description = "Optional comma-separated earlier answers as QUESTION_ID:VALUE, for example VRQ-AI-01:no,VRQ-SUB-01:yes")
    ),
    responses(
        (status = 200, description = "Review questions asked in the vendor's tier whose condition holds for its data shared and tier answers. A question whose condition waits for an earlier answer that was not supplied stays in the list, with its conditionalOn", body = VendorReviewQuestionsResponse),
        (status = 400, description = "Invalid vendor ID or answers query", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "This role cannot read vendor review questions", body = ApiError),
        (status = 404, description = "Vendor not found in this workspace", body = ApiError),
        (status = 409, description = "The vendor has no tier yet (tier_required)", body = ApiError),
        (status = 500, description = "Review questions could not be read", body = ApiError)
    )
)]
pub async fn for_vendor(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    query: Result<Query<ReviewQuestionsQuery>, QueryRejection>,
) -> Result<Json<VendorReviewQuestionsResponse>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let vendor_id = positive_id(&id)?;
    let Query(query) = query.map_err(|_| invalid())?;
    let set = shipped()?;
    let answers = set.parse_answers(query.answers.as_deref())?;
    let scope = sqlx::query_as::<_, VendorReviewScope>(
        "SELECT data_shared, tier, tier_answers
         FROM vendor_current
         WHERE (workspace_id, vendor_id) = ($1, $2)",
    )
    .bind(&member.workspace_id)
    .bind(vendor_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?
    .ok_or_else(not_found)?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    let tier = scope
        .tier
        .ok_or_else(|| conflict(ErrorCode::TierRequired))?;
    let review_must_examine_one_of = tiering::rule()?.review_must_examine_one_of(tier);
    let (domains, questions) = set.for_vendor(
        tier,
        scope.data_shared,
        scope.tier_answers.as_ref(),
        &answers,
    );
    Ok(Json(VendorReviewQuestionsResponse {
        access: member,
        vendor_id: vendor_id.to_string(),
        tier,
        data_shared: scope.data_shared,
        review_must_examine_one_of,
        source_note: set.source_note.clone(),
        licence_note: set.licence_note.clone(),
        domains,
        questions,
    }))
}

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};

    use super::*;

    const SHIPPED_PACKS: [&str; 3] = [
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

    fn shipped_json() -> Value {
        serde_json::from_str(SHIPPED).unwrap()
    }

    #[test]
    fn shipped_question_set_passes_validation_and_preserves_attribution() {
        assert!(require_valid().is_ok());
        let set = parse(SHIPPED).unwrap();
        assert_eq!(set.domains.len(), 10);
        assert_eq!(set.questions.len(), 78);

        let count_for = |tier: Tier| {
            set.questions
                .iter()
                .filter(|question| question.required_for_tiers.contains(&tier))
                .count()
        };
        assert_eq!(count_for(Tier::Low), 12);
        assert_eq!(count_for(Tier::Medium), 52);
        assert_eq!(count_for(Tier::High), 78);

        let library = library::require_valid().unwrap();
        let used_controls: HashSet<&str> = set
            .questions
            .iter()
            .flat_map(|question| question.starter_controls.iter().map(String::as_str))
            .collect();
        for control_id in &used_controls {
            assert!(library.entry(control_id).is_some(), "{control_id}");
        }

        // Every framework requirement code exists in a shipped framework pack.
        let packs: HashMap<String, HashSet<String>> = SHIPPED_PACKS
            .iter()
            .map(|raw| {
                let pack: Value = serde_json::from_str(raw).unwrap();
                let framework = pack["framework"].as_str().unwrap().to_owned();
                let codes = pack["requirements"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|requirement| requirement["identifier"].as_str().unwrap().to_owned())
                    .collect();
                (framework, codes)
            })
            .collect();
        for question in &set.questions {
            for (framework, codes) in &question.framework_requirements {
                let pack_codes = packs
                    .get(framework)
                    .unwrap_or_else(|| panic!("unknown framework {framework}"));
                for code in codes {
                    assert!(
                        pack_codes.contains(code),
                        "{}: {framework}/{code}",
                        question.id
                    );
                }
            }
        }

        // NCSC and ENISA attributions stay intact, and no em dashes ship.
        assert!(set.source_note.contains("UK NCSC OGL v3.0"));
        assert!(set.source_note.contains("ENISA"));
        let ncsc_sources = set
            .questions
            .iter()
            .flat_map(|question| &question.sources)
            .filter(|source| source.title.contains("NCSC") || source.title.contains("OGL v3.0"))
            .count();
        let enisa_sources = set
            .questions
            .iter()
            .flat_map(|question| &question.sources)
            .filter(|source| source.title.contains("ENISA"))
            .count();
        assert_eq!(ncsc_sources, 33);
        assert_eq!(enisa_sources, 23);
        assert!(!SHIPPED.contains('\u{2014}'));
        for question in &set.questions {
            let title = question.finding_title.trim();
            assert!(!title.is_empty(), "{}: empty findingTitle", question.id);
            assert!(
                title.chars().count() <= TITLE_MAX,
                "{}: findingTitle too long ({}): {title}",
                question.id,
                title.chars().count()
            );
            assert!(
                !title.ends_with('.') && !title.contains('_'),
                "{}: findingTitle should be a plain concise title: {title}",
                question.id
            );
        }
    }

    #[test]
    fn empty_or_overlong_finding_title_stops_startup() {
        let q0 = question_id(0);
        let empty = problems_after(|set| {
            set["questions"][0]["findingTitle"] = json!("   ");
        });
        assert_refused_by(&empty, &[&q0, "findingTitle"]);

        let overlong = problems_after(|set| {
            set["questions"][0]["findingTitle"] = json!("x".repeat(TITLE_MAX + 1));
        });
        let limit_phrase = format!("{TITLE_MAX} characters");
        assert_refused_by(&overlong, &[&q0, &limit_phrase]);
    }

    #[test]
    fn finding_title_uses_shared_title_max_limit() {
        let q0 = question_id(0);
        let title_85 = "x".repeat(85);
        let accepted = problems_after(|set| {
            set["questions"][0]["findingTitle"] = json!(title_85);
        });
        assert!(
            accepted.is_empty(),
            "85-char findingTitle should be accepted under TITLE_MAX ({}): {accepted:?}",
            crate::limits::TITLE_MAX
        );

        let over_limit = problems_after(|set| {
            set["questions"][0]["findingTitle"] = json!("x".repeat(crate::limits::TITLE_MAX + 1));
        });
        let limit_phrase = format!("{} characters", crate::limits::TITLE_MAX);
        assert_refused_by(&over_limit, &[&q0, &limit_phrase]);
    }

    /// The startup problems of the shipped set after `change`; empty when it is still accepted.
    fn problems_after(change: impl FnOnce(&mut Value)) -> Vec<String> {
        let mut broken = shipped_json();
        change(&mut broken);
        parse(&broken.to_string()).err().unwrap_or_default()
    }

    /// The set was refused and a problem names `culprit`, so a self-hoster can find the entry.
    #[track_caller]
    fn assert_refused_naming(problems: &[String], culprit: &str) {
        assert!(!problems.is_empty(), "{culprit}: the set was accepted");
        assert!(
            problems.iter().any(|problem| problem.contains(culprit)),
            "{culprit} is not named in {problems:?}"
        );
    }

    /// The set was refused with one problem that holds every one of `parts`: the culprit and the
    /// rule it broke. Another rule refusing the same edit does not satisfy it.
    #[track_caller]
    fn assert_refused_by(problems: &[String], parts: &[&str]) {
        assert!(
            problems
                .iter()
                .any(|problem| parts.iter().all(|part| problem.contains(part))),
            "no problem holds {parts:?} in {problems:?}"
        );
    }

    fn question_id(index: usize) -> String {
        shipped_json()["questions"][index]["id"]
            .as_str()
            .unwrap()
            .to_owned()
    }

    fn question_index(id: &str) -> usize {
        shipped_json()["questions"]
            .as_array()
            .unwrap()
            .iter()
            .position(|question| question["id"] == id)
            .unwrap()
    }

    fn first_question_named() -> String {
        format!("question '{}'", question_id(0))
    }

    #[test]
    fn a_tier_mapping_block_or_any_unknown_field_stops_startup() {
        assert!(!problems_after(|set| set["tierMapping"] = json!({})).is_empty());
        assert!(!problems_after(|set| set["unexpected"] = json!(true)).is_empty());
        assert!(startup_check(&parse("{}")).is_err());
    }

    #[test]
    fn an_unknown_tier_stops_startup_naming_the_question() {
        let id = question_id(3);
        let problems = problems_after(|set| {
            set["questions"][3]["requiredForTiers"] = json!(["low", "critical"]);
        });
        assert_refused_naming(&problems, &format!("question '{id}'"));

        let mut broken = shipped_json();
        broken["questions"][3]["requiredForTiers"] = json!(["critical"]);
        let message = startup_check(&parse(&broken.to_string()))
            .unwrap_err()
            .to_string();
        assert!(message.contains(&id), "{message}");
    }

    #[test]
    fn an_unknown_question_field_or_answer_type_stops_startup_naming_the_question() {
        let named = format!("question '{}'", question_id(3));
        let unknown_field = problems_after(|set| {
            set["questions"][3]["unexpected"] = json!(true);
        });
        assert_refused_naming(&unknown_field, &named);
        let unknown_answer_type = problems_after(|set| {
            set["questions"][3]["answerType"] = json!("essay");
        });
        assert_refused_naming(&unknown_answer_type, &named);
    }

    #[test]
    fn an_unsupported_format_version_stops_startup() {
        let problems = problems_after(|set| set["formatVersion"] = json!(2));
        assert_refused_naming(&problems, "formatVersion");
    }

    #[test]
    fn a_question_set_for_another_tiering_version_stops_startup() {
        let wrong_version = tiering::shipped().as_ref().unwrap().format_version() + 1;
        let problems = problems_after(|set| set["tieringRuleVersion"] = json!(wrong_version));
        assert_refused_naming(&problems, "tieringRuleVersion");
    }

    #[test]
    fn a_set_without_its_source_and_licence_notes_stops_startup() {
        assert!(!problems_after(|set| set["sourceNote"] = json!(" ")).is_empty());
        assert!(!problems_after(|set| set["licenceNote"] = json!("")).is_empty());
    }

    #[test]
    fn a_set_without_domains_stops_startup() {
        // Its questions are refused for their unknown domain too, so only the rule on the
        // domain list itself can give this problem.
        let problems = problems_after(|set| set["domains"] = json!([]));
        assert_refused_by(&problems, &["domains must not be empty"]);
    }

    #[test]
    fn a_set_without_questions_stops_startup() {
        assert!(!problems_after(|set| set["questions"] = json!([])).is_empty());
    }

    #[test]
    fn a_duplicate_domain_id_stops_startup_naming_the_domain() {
        let domain = shipped_json()["domains"][0]["id"]
            .as_str()
            .unwrap()
            .to_owned();
        let problems = problems_after(|set| set["domains"][1]["id"] = json!(domain.clone()));
        assert_refused_naming(&problems, &format!("domain '{domain}'"));
    }

    #[test]
    fn a_domain_with_a_blank_id_stops_startup() {
        let problems = problems_after(|set| set["domains"][0]["id"] = json!(" "));
        assert_refused_by(&problems, &["domain ' '", "empty or duplicate id"]);
    }

    #[test]
    fn a_domain_without_its_title_stops_startup_naming_the_domain() {
        let domain = shipped_json()["domains"][0]["id"]
            .as_str()
            .unwrap()
            .to_owned();
        let problems = problems_after(|set| set["domains"][0]["title"] = json!(" "));
        assert_refused_by(
            &problems,
            &[&format!("domain '{domain}'"), "title and description"],
        );
    }

    #[test]
    fn a_domain_without_its_description_stops_startup_naming_the_domain() {
        let domain = shipped_json()["domains"][0]["id"]
            .as_str()
            .unwrap()
            .to_owned();
        let problems = problems_after(|set| set["domains"][0]["description"] = json!(" "));
        assert_refused_naming(&problems, &format!("domain '{domain}'"));
    }

    #[test]
    fn a_duplicate_question_id_stops_startup_naming_the_question() {
        let id = question_id(0);
        let problems = problems_after(|set| set["questions"][1]["id"] = json!(id.clone()));
        assert_refused_naming(&problems, &first_question_named());
    }

    #[test]
    fn a_question_with_a_blank_id_stops_startup() {
        let problems = problems_after(|set| set["questions"][0]["id"] = json!(" "));
        assert_refused_by(&problems, &["question ' '", "empty or duplicate id"]);
    }

    #[test]
    fn a_question_in_an_unknown_domain_stops_startup_naming_the_question() {
        let problems =
            problems_after(|set| set["questions"][0]["domain"] = json!("nonexistent-domain"));
        assert_refused_naming(&problems, &first_question_named());
    }

    #[test]
    fn a_question_without_tiers_stops_startup_naming_the_question() {
        let problems = problems_after(|set| set["questions"][0]["requiredForTiers"] = json!([]));
        assert_refused_naming(&problems, &first_question_named());
    }

    #[test]
    fn a_question_listing_a_tier_twice_stops_startup_naming_the_question() {
        let problems =
            problems_after(|set| set["questions"][0]["requiredForTiers"] = json!(["low", "low"]));
        assert_refused_naming(&problems, &first_question_named());
    }

    #[test]
    fn a_question_with_blank_text_stops_startup_naming_the_question() {
        for field in ["text", "evidenceExpected", "findingTrigger"] {
            let problems = problems_after(|set| set["questions"][0][field] = json!("  "));
            assert_refused_naming(&problems, &first_question_named());
        }
    }

    #[test]
    fn a_question_without_sources_stops_startup_naming_the_question() {
        let none = problems_after(|set| set["questions"][0]["sources"] = json!([]));
        assert_refused_naming(&none, &first_question_named());
        let blank_url = problems_after(|set| set["questions"][0]["sources"][0]["url"] = json!(""));
        assert_refused_naming(&blank_url, &first_question_named());
    }

    #[test]
    fn a_source_without_its_title_stops_startup_naming_the_question() {
        let problems =
            problems_after(|set| set["questions"][0]["sources"][0]["title"] = json!(" "));
        assert_refused_by(&problems, &[&first_question_named(), "valid sources"]);
    }

    #[test]
    fn a_source_without_its_date_read_stops_startup_naming_the_question() {
        let problems =
            problems_after(|set| set["questions"][0]["sources"][0]["dateRead"] = json!(" "));
        assert_refused_by(&problems, &[&first_question_named(), "valid sources"]);
    }

    #[test]
    fn a_choice_question_without_usable_options_stops_startup_naming_the_question() {
        let choice = question_index("VRQ-GOV-02");
        assert_eq!(
            shipped_json()["questions"][choice]["answerType"],
            "multi_choice"
        );
        let named = format!("question '{}'", question_id(choice));

        let missing = problems_after(|set| {
            set["questions"][choice]
                .as_object_mut()
                .unwrap()
                .remove("options");
        });
        assert_refused_naming(&missing, &named);

        let duplicate = problems_after(|set| {
            let first = set["questions"][choice]["options"][0].clone();
            set["questions"][choice]["options"][1] = first;
        });
        assert_refused_naming(&duplicate, &named);

        let blank_label =
            problems_after(|set| set["questions"][choice]["options"][0]["label"] = json!(" "));
        assert_refused_naming(&blank_label, &named);
    }

    #[test]
    fn a_choice_option_with_a_blank_id_stops_startup_naming_the_question() {
        let choice = question_index("VRQ-GOV-02");
        let problems =
            problems_after(|set| set["questions"][choice]["options"][0]["id"] = json!(" "));
        assert_refused_by(
            &problems,
            &[&format!("question '{}'", question_id(choice)), "option"],
        );
    }

    #[test]
    fn options_on_a_question_that_is_not_a_choice_stop_startup_naming_the_question() {
        let yes_no = question_index("VRQ-AI-01");
        let problems = problems_after(|set| {
            set["questions"][yes_no]["options"] = json!([{"id": "yes", "label": "Yes"}]);
        });
        assert_refused_naming(&problems, &format!("question '{}'", question_id(yes_no)));
    }

    #[test]
    fn a_question_without_starter_controls_stops_startup_naming_the_question() {
        let problems = problems_after(|set| set["questions"][0]["starterControls"] = json!([]));
        assert_refused_naming(&problems, &first_question_named());
    }

    #[test]
    fn a_starter_control_listed_twice_stops_startup_naming_the_question() {
        let problems = problems_after(|set| {
            let first = set["questions"][0]["starterControls"][0].clone();
            set["questions"][0]["starterControls"] = json!([first.clone(), first]);
        });
        assert_refused_naming(&problems, &first_question_named());
    }

    #[test]
    fn an_unknown_starter_control_stops_startup_naming_the_question_and_the_control() {
        let problems = problems_after(|set| {
            set["questions"][0]["starterControls"][0] = json!("nonexistent-control");
        });
        assert_refused_naming(&problems, &first_question_named());
        assert_refused_naming(&problems, "nonexistent-control");

        let mut broken = shipped_json();
        broken["questions"][0]["starterControls"][0] = json!("nonexistent-control");
        let message = startup_check(&parse(&broken.to_string()))
            .unwrap_err()
            .to_string();
        assert!(message.contains(&question_id(0)), "{message}");
    }

    /// A condition on `question 0` of the shipped set, which has none, and the problems it gives.
    fn problems_with_condition(condition: Value) -> Vec<String> {
        problems_after(|set| set["questions"][0]["conditionalOn"] = condition)
    }

    #[test]
    fn a_condition_on_a_field_that_is_not_documented_stops_startup() {
        // A vendor field for AI use must not exist, and `tier` is not a condition either.
        for field in [
            "usesAi",
            "tier",
            "answers",
            "tierAnswers",
            "dataShared.value",
        ] {
            let problems = problems_with_condition(
                json!({"field": field, "operator": "eq", "value": "yes", "note": "n"}),
            );
            assert_refused_naming(&problems, &first_question_named());
        }
    }

    #[test]
    fn a_data_shared_condition_on_an_unknown_value_stops_startup() {
        let problems = problems_with_condition(
            json!({"field": "dataShared", "operator": "eq", "value": "public", "note": "n"}),
        );
        assert_refused_naming(&problems, &first_question_named());
    }

    #[test]
    fn a_condition_value_that_does_not_fit_its_operator_stops_startup() {
        for (operator, value) in [("eq", json!(["personal"])), ("in", json!("personal"))] {
            let problems = problems_with_condition(
                json!({"field": "dataShared", "operator": operator, "value": value, "note": "n"}),
            );
            assert_refused_naming(&problems, &first_question_named());
        }
    }

    /// Refused as a value that does not fit its operator. The rule on a field's known values
    /// would also refuse a blank value, so the problem is named to tell the two rules apart.
    #[track_caller]
    fn assert_condition_value_refused(operator: &str, value: Value) {
        let problems = problems_with_condition(
            json!({"field": "dataShared", "operator": operator, "value": value, "note": "n"}),
        );
        assert_refused_by(
            &problems,
            &[
                &first_question_named(),
                "condition value does not match operator",
            ],
        );
    }

    #[test]
    fn a_condition_with_an_empty_in_list_stops_startup() {
        assert_condition_value_refused("in", json!([]));
    }

    #[test]
    fn a_condition_with_a_blank_single_value_stops_startup() {
        assert_condition_value_refused("eq", json!(""));
        assert_condition_value_refused("eq", json!(" "));
    }

    #[test]
    fn a_condition_with_a_blank_value_in_its_in_list_stops_startup() {
        assert_condition_value_refused("in", json!([" "]));
        assert_condition_value_refused("in", json!(["personal", ""]));
    }

    #[test]
    fn a_tier_answers_condition_on_an_unknown_question_or_option_stops_startup() {
        for (field, value) in [
            ("tierAnswers.unknown_q", "yes"),
            ("tierAnswers.system_access", "maybe"),
        ] {
            let problems = problems_with_condition(
                json!({"field": field, "operator": "eq", "value": value, "note": "n"}),
            );
            assert_refused_naming(&problems, &first_question_named());
        }
    }

    #[test]
    fn a_condition_on_a_question_that_is_not_earlier_stops_startup() {
        // A question that does not exist, one that comes later, and the question itself.
        for gate in ["VRQ-NOPE-99", "VRQ-AI-01", "VRQ-GOV-01"] {
            let problems = problems_with_condition(
                json!({"field": format!("answers.{gate}"), "operator": "eq", "value": "yes", "note": "n"}),
            );
            assert_refused_naming(&problems, &first_question_named());
        }
    }

    #[test]
    fn a_condition_without_a_note_stops_startup() {
        let problems = problems_with_condition(
            json!({"field": "dataShared", "operator": "eq", "value": "none", "note": " "}),
        );
        assert_refused_naming(&problems, &first_question_named());
    }

    #[test]
    fn a_condition_on_an_answer_the_earlier_question_cannot_give_stops_startup() {
        // VRQ-AI-01 is answered yes or no.
        let follow_up = question_index("VRQ-AI-02");
        let problems = problems_after(|set| {
            set["questions"][follow_up]["conditionalOn"]["value"] = json!("maybe");
        });
        assert_refused_naming(&problems, &format!("question '{}'", question_id(follow_up)));
    }

    #[test]
    fn a_condition_on_a_question_not_asked_in_every_tier_stops_startup() {
        let gate = question_index("VRQ-AI-01");
        let follow_up = question_index("VRQ-AI-02");
        let problems = problems_after(|set| {
            set["questions"][gate]["requiredForTiers"] = json!(["high"]);
        });
        assert_refused_naming(&problems, &format!("question '{}'", question_id(follow_up)));
    }

    #[test]
    fn condition_resolution_handles_tier_data_shared_tier_answers_and_earlier_answers() {
        let set = parse(SHIPPED).unwrap();
        let none_answers = BTreeMap::new();
        let both_yes = BTreeMap::from([
            ("system_access".to_owned(), "yes".to_owned()),
            ("service_dependency".to_owned(), "yes".to_owned()),
        ]);
        let both_no = BTreeMap::from([
            ("system_access".to_owned(), "no".to_owned()),
            ("service_dependency".to_owned(), "no".to_owned()),
        ]);

        let (low_domains, low_qs) =
            set.for_vendor(Tier::Low, DataShared::None, Some(&both_no), &none_answers);
        assert_eq!(low_qs.len(), 12);
        assert_eq!(low_domains.len(), 8);

        let (_, med_full) = set.for_vendor(
            Tier::Medium,
            DataShared::Internal,
            Some(&both_yes),
            &none_answers,
        );
        assert_eq!(med_full.len(), 52);

        let (_, med_plain) = set.for_vendor(
            Tier::Medium,
            DataShared::Internal,
            Some(&both_no),
            &none_answers,
        );
        assert_eq!(med_plain.len(), 50);

        let (_, high_special) = set.for_vendor(
            Tier::High,
            DataShared::SpecialCategory,
            Some(&both_yes),
            &none_answers,
        );
        assert_eq!(high_special.len(), 78);

        let (_, high_personal) = set.for_vendor(
            Tier::High,
            DataShared::Personal,
            Some(&both_no),
            &none_answers,
        );
        assert_eq!(high_personal.len(), 72);

        // If a High-tier vendor does not share personal data (for example under an edited
        // tiering.json), VRQ-PRI-09 is excluded and VRQ-PRI-10 / VRQ-PRI-11 are excluded with it.
        let (_, high_internal) = set.for_vendor(
            Tier::High,
            DataShared::Internal,
            Some(&both_no),
            &none_answers,
        );
        let ids: HashSet<&str> = high_internal
            .iter()
            .map(|question| question.id.as_str())
            .collect();
        assert!(!ids.contains("VRQ-PRI-09"));
        assert!(!ids.contains("VRQ-PRI-10"));
        assert!(!ids.contains("VRQ-PRI-11"));
    }
}
