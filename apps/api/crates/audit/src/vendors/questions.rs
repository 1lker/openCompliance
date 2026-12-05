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
    http::{HeaderMap, StatusCode},
};
use serde::{Deserialize, Serialize};
use sqlx::FromRow;
use utoipa::ToSchema;

use super::{DataShared, ExaminedKind, Tier, tiering};
use crate::{
    ApiError, ApiFailure, AppState,
    access::{self, Member},
    api_error,
    control_register::{invalid, not_found, positive_id, starter_controls::library},
};

const SHIPPED: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../vendor-review-questions/questions.json"
));
const FORMAT_VERSION: u32 = 1;

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum AnswerType {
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
pub struct QuestionOption {
    id: String,
    label: String,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum ConditionOperator {
    Eq,
    In,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[serde(untagged)]
pub enum ConditionValue {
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
pub struct QuestionCondition {
    field: String,
    operator: ConditionOperator,
    value: ConditionValue,
    note: String,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct QuestionSource {
    title: String,
    url: String,
    date_read: String,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct QuestionDomain {
    id: String,
    title: String,
    description: String,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ReviewQuestion {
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
    starter_controls: Vec<String>,
    framework_requirements: BTreeMap<String, Vec<String>>,
    sources: Vec<QuestionSource>,
}

/// The vendor review question set as shipped.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct QuestionSet {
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
    /// Returns the represented domains and questions for one vendor, resolving tier,
    /// `dataShared`, `tierAnswers`, and any supplied earlier answers.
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

    fn parse_answers(&self, raw: Option<&str>) -> Result<BTreeMap<String, String>, ApiFailure> {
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

fn parse(source: &str) -> Result<QuestionSet, Vec<String>> {
    let set: QuestionSet =
        serde_json::from_str(source).map_err(|error| vec![format!("malformed: {error}")])?;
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
        {
            problems.push(format!(
                "question '{id}': text, evidenceExpected and findingTrigger must not be empty"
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

fn shipped() -> Result<&'static QuestionSet, ApiFailure> {
    loaded().as_ref().map_err(|_| {
        api_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "vendor_review_questions_unavailable",
        )
    })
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
        (status = 200, description = "Review questions matching the vendor's tier, data shared, tier answers, and any supplied earlier answers", body = VendorReviewQuestionsResponse),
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
) -> Result<Json<VendorReviewQuestionsResponse>, ApiFailure> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    if !member.is_operator() {
        return Err(crate::route_guard::wrong_role());
    }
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
    .map_err(access::unavailable)?
    .ok_or_else(not_found)?;
    tx.commit().await.map_err(access::unavailable)?;
    let tier = scope
        .tier
        .ok_or_else(|| api_error(StatusCode::CONFLICT, "tier_required"))?;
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
        assert_eq!(library.entries.len(), 73);
        assert_eq!(used_controls.len(), 71);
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
    }

    #[test]
    fn unknown_field_including_tier_mapping_and_unknown_tier_stop_startup() {
        let mut with_tier_mapping = shipped_json();
        with_tier_mapping["tierMapping"] = json!({});
        assert!(startup_check(&parse(&with_tier_mapping.to_string())).is_err());

        let mut extra_question_field = shipped_json();
        extra_question_field["questions"][0]["unexpected"] = json!(true);
        assert!(startup_check(&parse(&extra_question_field.to_string())).is_err());

        let mut bad_tier = shipped_json();
        bad_tier["questions"][0]["requiredForTiers"][0] = json!("critical");
        assert!(startup_check(&parse(&bad_tier.to_string())).is_err());

        assert!(startup_check(&parse("{}")).is_err());
    }

    #[test]
    fn unsupported_format_or_tiering_version_stops_startup() {
        let mut bad_format = shipped_json();
        bad_format["formatVersion"] = json!(2);
        let errors = parse(&bad_format.to_string()).unwrap_err();
        assert!(errors.iter().any(|error| error.contains("formatVersion")));

        let mut bad_tiering = shipped_json();
        bad_tiering["tieringRuleVersion"] = json!(2);
        let errors = parse(&bad_tiering.to_string()).unwrap_err();
        assert!(
            errors
                .iter()
                .any(|error| error.contains("tieringRuleVersion"))
        );
    }

    #[test]
    fn duplicate_ids_or_unknown_domain_or_empty_tiers_stop_startup() {
        let mut duplicate_id = shipped_json();
        duplicate_id["questions"][1]["id"] = duplicate_id["questions"][0]["id"].clone();
        let errors = parse(&duplicate_id.to_string()).unwrap_err();
        assert!(errors.iter().any(|error| error.contains("duplicate id")));

        let mut unknown_domain = shipped_json();
        unknown_domain["questions"][0]["domain"] = json!("nonexistent-domain");
        let errors = parse(&unknown_domain.to_string()).unwrap_err();
        assert!(errors.iter().any(|error| error.contains("unknown domain")));

        let mut empty_tiers = shipped_json();
        empty_tiers["questions"][0]["requiredForTiers"] = json!([]);
        let errors = parse(&empty_tiers.to_string()).unwrap_err();
        assert!(
            errors
                .iter()
                .any(|error| error.contains("requiredForTiers must not be empty"))
        );

        let mut duplicate_tier = shipped_json();
        duplicate_tier["questions"][0]["requiredForTiers"] = json!(["low", "low"]);
        let errors = parse(&duplicate_tier.to_string()).unwrap_err();
        assert!(errors.iter().any(|error| error.contains("duplicate tier")));
    }

    #[test]
    fn answer_options_must_match_answer_type() {
        let mut missing_options = shipped_json();
        let single_choice_idx = missing_options["questions"]
            .as_array()
            .unwrap()
            .iter()
            .position(|question| question["answerType"] == "single_choice")
            .unwrap();
        missing_options["questions"][single_choice_idx]
            .as_object_mut()
            .unwrap()
            .remove("options");
        let errors = parse(&missing_options.to_string()).unwrap_err();
        assert!(errors.iter().any(|error| error.contains("needs options")));

        let mut extra_options = shipped_json();
        let yes_no_idx = extra_options["questions"]
            .as_array()
            .unwrap()
            .iter()
            .position(|question| question["answerType"] == "yes_no")
            .unwrap();
        extra_options["questions"][yes_no_idx]["options"] = json!([{"id": "yes", "label": "Yes"}]);
        let errors = parse(&extra_options.to_string()).unwrap_err();
        assert!(
            errors
                .iter()
                .any(|error| error.contains("must not define options"))
        );
    }

    #[test]
    fn unknown_starter_control_stops_startup() {
        let mut unknown_control = shipped_json();
        let qid = unknown_control["questions"][0]["id"]
            .as_str()
            .unwrap()
            .to_owned();
        unknown_control["questions"][0]["starterControls"][0] = json!("nonexistent-control");
        let result = parse(&unknown_control.to_string());
        assert!(startup_check(&result).is_err());
        let errors = result.unwrap_err();
        assert!(
            errors
                .iter()
                .any(|error| error.contains(&qid) && error.contains("nonexistent-control")),
            "{errors:?}"
        );

        let mut empty_controls = shipped_json();
        empty_controls["questions"][0]["starterControls"] = json!([]);
        assert!(parse(&empty_controls.to_string()).is_err());
    }

    #[test]
    fn invalid_condition_references_stop_startup() {
        let cases = [
            (
                "unsupported field",
                json!({"field": "usesAi", "operator": "eq", "value": "yes", "note": "Unsupported"}),
                "unsupported condition field",
            ),
            (
                "unknown dataShared",
                json!({"field": "dataShared", "operator": "eq", "value": "public", "note": "Bad data"}),
                "unknown dataShared value",
            ),
            (
                "unknown tierAnswers question",
                json!({"field": "tierAnswers.unknown_q", "operator": "eq", "value": "yes", "note": "Bad tier q"}),
                "unknown tierAnswers reference",
            ),
            (
                "unknown tierAnswers option",
                json!({"field": "tierAnswers.system_access", "operator": "eq", "value": "maybe", "note": "Bad tier opt"}),
                "unknown tierAnswers reference",
            ),
            (
                "missing earlier question",
                json!({"field": "answers.VRQ-NOPE-99", "operator": "eq", "value": "yes", "note": "Missing q"}),
                "missing or non-earlier question",
            ),
            (
                "forward reference to later question",
                json!({"field": "answers.VRQ-AI-01", "operator": "eq", "value": "yes", "note": "Forward ref"}),
                "missing or non-earlier question",
            ),
            (
                "operator value mismatch",
                json!({"field": "dataShared", "operator": "eq", "value": ["personal"], "note": "Wrong shape"}),
                "does not match operator",
            ),
        ];

        for (label, condition, expected) in cases {
            let mut broken = shipped_json();
            broken["questions"][0]["conditionalOn"] = condition;
            let errors = parse(&broken.to_string()).unwrap_err();
            assert!(
                errors.iter().any(|error| error.contains(expected)),
                "{label}: {errors:?}"
            );
        }

        // Invalid answer value for a real earlier gate question (VRQ-AI-01 is yes_no).
        let mut bad_gate_value = shipped_json();
        let ai2_idx = bad_gate_value["questions"]
            .as_array()
            .unwrap()
            .iter()
            .position(|question| question["id"] == "VRQ-AI-02")
            .unwrap();
        bad_gate_value["questions"][ai2_idx]["conditionalOn"]["value"] = json!("maybe");
        let errors = parse(&bad_gate_value.to_string()).unwrap_err();
        assert!(
            errors
                .iter()
                .any(|error| error.contains("invalid answer 'maybe'")),
            "{errors:?}"
        );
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
