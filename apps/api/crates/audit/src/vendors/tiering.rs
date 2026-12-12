//! The documented vendor tiering rule: the questions, the tier each answer gives, and the review
//! interval and required review contents of each tier. Defaults live in
//! `apps/api/vendor-tiering/tiering.json`; see `docs/vendor-register.md`.

use std::{collections::BTreeMap, io, sync::OnceLock};

use chrono::{Months, NaiveDate};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use super::{DataShared, ExaminedKind, Tier};
use crate::{AppError, ErrorCode, control_register::starter_controls::library::ReviewInterval};

const SHIPPED: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../vendor-tiering/tiering.json"
));
const FORMAT_VERSION: u32 = 2;

#[derive(Clone, Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct TierOption {
    id: String,
    label: String,
    tier: Tier,
}

#[derive(Clone, Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct TierQuestion {
    id: String,
    text: String,
    /// Plain-language help explaining what a Yes answer means for this vendor.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schema(required = false, nullable = false)]
    help: Option<String>,
    /// Framework references the question rests on.
    source: String,
    options: Vec<TierOption>,
}

#[derive(Clone, Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct DataSharedTiers {
    source: String,
    tiers: BTreeMap<DataShared, Tier>,
}

#[derive(Clone, Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct TierRule {
    id: Tier,
    review_interval: ReviewInterval,
    /// A review of a vendor in this tier examines at least one of these. Empty means no requirement.
    review_must_examine_one_of: Vec<ExaminedKind>,
    source: String,
}

/// The tiering rule as shipped, served to the web so forms show the same questions.
#[derive(Clone, Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Tiering {
    format_version: u32,
    note: String,
    data_shared: DataSharedTiers,
    questions: Vec<TierQuestion>,
    tiers: Vec<TierRule>,
}

impl Tiering {
    /// The tier for the data shared and answers, or None when a question that can raise the tier
    /// above the data-shared baseline is missing, or when any supplied question or option is
    /// unknown.
    pub(crate) fn tier(
        &self,
        data_shared: DataShared,
        answers: &BTreeMap<String, String>,
    ) -> Option<Tier> {
        let baseline = *self.data_shared.tiers.get(&data_shared)?;
        for key in answers.keys() {
            if !self.questions.iter().any(|question| question.id == *key) {
                return None;
            }
        }
        let mut tier = baseline;
        for question in &self.questions {
            let can_raise = question.options.iter().any(|option| option.tier > baseline);
            match answers.get(&question.id) {
                Some(answer) => {
                    let option = question
                        .options
                        .iter()
                        .find(|option| &option.id == answer)?;
                    tier = tier.max(option.tier);
                }
                None if can_raise => return None,
                None => {}
            }
        }
        Some(tier)
    }

    fn rule(&self, tier: Tier) -> Option<&TierRule> {
        self.tiers.iter().find(|rule| rule.id == tier)
    }

    /// The next review date: the interval of the tier after the given day.
    pub fn next_review(&self, tier: Tier, from: NaiveDate) -> Option<NaiveDate> {
        from.checked_add_months(Months::new(self.rule(tier)?.review_interval.months()))
    }

    /// The format version of the loaded tiering rule.
    pub(crate) fn format_version(&self) -> u32 {
        self.format_version
    }

    /// Whether the tiering rule defines `option_id` for tier question `question_id`.
    pub(crate) fn has_question_option(&self, question_id: &str, option_id: &str) -> bool {
        self.questions.iter().any(|question| {
            question.id == question_id
                && question.options.iter().any(|option| option.id == option_id)
        })
    }

    /// What a review of a vendor in `tier` must examine at least one of.
    pub(crate) fn review_must_examine_one_of(&self, tier: Tier) -> Vec<ExaminedKind> {
        self.rule(tier)
            .map(|rule| rule.review_must_examine_one_of.clone())
            .unwrap_or_default()
    }

    /// Whether a review that examined these kinds meets the tier's required contents.
    pub(crate) fn review_complete(&self, tier: Tier, examined: &[ExaminedKind]) -> bool {
        self.rule(tier).is_some_and(|rule| {
            rule.review_must_examine_one_of.is_empty()
                || rule
                    .review_must_examine_one_of
                    .iter()
                    .any(|kind| examined.contains(kind))
        })
    }
}

fn parse(source: &str) -> Result<Tiering, String> {
    let tiering: Tiering = serde_json::from_str(source).map_err(|error| error.to_string())?;
    if tiering.format_version != FORMAT_VERSION {
        return Err(format!("format version must be {FORMAT_VERSION}"));
    }
    for tier in [Tier::Low, Tier::Medium, Tier::High] {
        if tiering.tiers.iter().filter(|rule| rule.id == tier).count() != 1 {
            return Err("every tier needs exactly one rule".to_owned());
        }
    }
    for shared in [
        DataShared::None,
        DataShared::Internal,
        DataShared::Personal,
        DataShared::SpecialCategory,
    ] {
        if !tiering.data_shared.tiers.contains_key(&shared) {
            return Err("every kind of data shared needs a tier".to_owned());
        }
    }
    if tiering
        .questions
        .iter()
        .any(|question| question.options.is_empty())
    {
        return Err("every question needs an option".to_owned());
    }
    if tiering.questions.iter().any(|question| {
        question
            .help
            .as_deref()
            .is_none_or(|help| help.trim().is_empty())
    }) {
        return Err("every question needs plain help text".to_owned());
    }
    Ok(tiering)
}

pub(crate) fn shipped() -> &'static Result<Tiering, String> {
    static TIERING: OnceLock<Result<Tiering, String>> = OnceLock::new();
    TIERING.get_or_init(|| parse(SHIPPED))
}

/// Validates the shipped tiering rule before the server starts.
pub fn require_valid() -> io::Result<()> {
    shipped()
        .as_ref()
        .map(|_| ())
        .map_err(|error| io::Error::other(format!("vendor tiering rule is invalid: {error}")))
}

/// The shipped rule; startup refuses an invalid one, so the error is only a safeguard.
pub fn rule() -> Result<&'static Tiering, AppError> {
    shipped()
        .as_ref()
        .map_err(|_| AppError::internal(ErrorCode::VendorTieringUnavailable))
}

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};

    use super::*;

    fn answers(entries: &[(&str, &str)]) -> BTreeMap<String, String> {
        entries
            .iter()
            .map(|(question, option)| ((*question).to_owned(), (*option).to_owned()))
            .collect()
    }

    fn fixture_json() -> Value {
        json!({
            "formatVersion": FORMAT_VERSION,
            "note": "Fixture tiering rule.",
            "dataShared": {
                "source": "Fixture source",
                "tiers": {
                    "none": "low",
                    "internal": "medium",
                    "personal": "high",
                    "special_category": "high"
                }
            },
            "questions": [
                {
                    "id": "system_access",
                    "text": "System access question",
                    "help": "Answer Yes when the vendor connects to internal systems.",
                    "source": "Fixture source",
                    "options": [
                        { "id": "no", "label": "No", "tier": "low" },
                        { "id": "yes", "label": "Yes", "tier": "medium" },
                        { "id": "admin", "label": "Admin", "tier": "high" }
                    ]
                },
                {
                    "id": "service_dependency",
                    "text": "Service dependency question",
                    "help": "Answer Yes when an outage interrupts a service in scope.",
                    "source": "Fixture source",
                    "options": [
                        { "id": "no", "label": "No", "tier": "low" },
                        { "id": "yes", "label": "Yes", "tier": "medium" }
                    ]
                }
            ],
            "tiers": [
                {
                    "id": "high",
                    "reviewInterval": "quarterly",
                    "reviewMustExamineOneOf": ["report", "certificate"],
                    "source": "Fixture source"
                },
                {
                    "id": "medium",
                    "reviewInterval": "half_yearly",
                    "reviewMustExamineOneOf": ["report", "questionnaire"],
                    "source": "Fixture source"
                },
                {
                    "id": "low",
                    "reviewInterval": "yearly",
                    "reviewMustExamineOneOf": [],
                    "source": "Fixture source"
                }
            ]
        })
    }

    #[test]
    fn shipped_tiering_rule_passes_require_valid() {
        assert!(require_valid().is_ok());
        let Ok(loaded) = rule() else {
            panic!("shipped tiering rule must load");
        };
        assert_eq!(loaded.format_version(), FORMAT_VERSION);
        assert!(
            loaded.questions.iter().all(|question| {
                question
                    .help
                    .as_deref()
                    .is_some_and(|help| !help.trim().is_empty())
                    && !question.source.trim().is_empty()
            }),
            "every shipped tier question must carry non-empty plain help and source references"
        );
        let baseline = answers(&[("system_access", "no"), ("service_dependency", "no")]);
        assert_eq!(
            loaded.tier(DataShared::SpecialCategory, &baseline),
            Some(Tier::High)
        );
    }

    #[test]
    fn invalid_format_version_is_rejected() {
        assert!(parse(&fixture_json().to_string()).is_ok());

        for version in [0, FORMAT_VERSION + 1] {
            let mut broken = fixture_json();
            broken["formatVersion"] = json!(version);
            assert!(
                parse(&broken.to_string()).is_err(),
                "formatVersion {version} must be rejected"
            );
        }
    }

    #[test]
    fn missing_or_duplicate_tier_rule_is_rejected() {
        for tier in ["low", "medium", "high"] {
            let mut missing = fixture_json();
            missing["tiers"]
                .as_array_mut()
                .unwrap()
                .retain(|rule| rule["id"].as_str() != Some(tier));
            assert!(
                parse(&missing.to_string()).is_err(),
                "missing tier rule {tier} must be rejected"
            );

            let mut duplicate = fixture_json();
            let extra = duplicate["tiers"]
                .as_array()
                .unwrap()
                .iter()
                .find(|rule| rule["id"].as_str() == Some(tier))
                .cloned()
                .unwrap();
            duplicate["tiers"].as_array_mut().unwrap().push(extra);
            assert!(
                parse(&duplicate.to_string()).is_err(),
                "duplicate tier rule {tier} must be rejected"
            );
        }
    }

    #[test]
    fn missing_data_shared_tier_mapping_is_rejected() {
        for key in ["none", "internal", "personal", "special_category"] {
            let mut broken = fixture_json();
            broken["dataShared"]["tiers"]
                .as_object_mut()
                .unwrap()
                .remove(key);
            assert!(
                parse(&broken.to_string()).is_err(),
                "missing dataShared tier {key} must be rejected"
            );
        }
    }

    #[test]
    fn question_with_empty_options_is_rejected() {
        for index in 0..2 {
            let mut broken = fixture_json();
            broken["questions"][index]["options"] = json!([]);
            assert!(
                parse(&broken.to_string()).is_err(),
                "question {index} with empty options must be rejected"
            );
        }
    }

    #[test]
    fn question_without_help_is_rejected() {
        let mut missing = fixture_json();
        missing["questions"][0]
            .as_object_mut()
            .unwrap()
            .remove("help");
        assert!(parse(&missing.to_string()).is_err());

        let mut blank = fixture_json();
        blank["questions"][1]["help"] = json!("   ");
        assert!(parse(&blank.to_string()).is_err());
    }

    #[test]
    fn unknown_fields_are_rejected() {
        let mut top_level = fixture_json();
        top_level["unexpected"] = json!(true);
        assert!(parse(&top_level.to_string()).is_err());

        let mut data_shared = fixture_json();
        data_shared["dataShared"]["unexpected"] = json!(true);
        assert!(parse(&data_shared.to_string()).is_err());

        let mut question = fixture_json();
        question["questions"][0]["unexpected"] = json!(true);
        assert!(parse(&question.to_string()).is_err());

        let mut option = fixture_json();
        option["questions"][0]["options"][0]["unexpected"] = json!(true);
        assert!(parse(&option.to_string()).is_err());

        let mut tier_rule = fixture_json();
        tier_rule["tiers"][0]["unexpected"] = json!(true);
        assert!(parse(&tier_rule.to_string()).is_err());
    }

    #[test]
    fn tier_evaluates_all_data_shared_kinds_and_rejects_invalid_answers() {
        let tiering = parse(&fixture_json().to_string()).unwrap();

        for (shared, access, dependency, expected) in [
            (DataShared::None, "no", "no", Tier::Low),
            (DataShared::None, "yes", "no", Tier::Medium),
            (DataShared::None, "no", "yes", Tier::Medium),
            (DataShared::None, "admin", "no", Tier::High),
            (DataShared::Internal, "no", "no", Tier::Medium),
            (DataShared::Internal, "admin", "no", Tier::High),
            (DataShared::Personal, "no", "no", Tier::High),
            (DataShared::SpecialCategory, "no", "no", Tier::High),
        ] {
            let reply = answers(&[
                ("system_access", access),
                ("service_dependency", dependency),
            ]);
            assert_eq!(
                tiering.tier(shared, &reply),
                Some(expected),
                "{shared:?} ({access}, {dependency})"
            );
        }

        // Verify SpecialCategory reads its own mapping independently of Personal.
        let mut distinct = fixture_json();
        distinct["dataShared"]["tiers"]["personal"] = json!("medium");
        distinct["dataShared"]["tiers"]["special_category"] = json!("high");
        let distinct_tiering = parse(&distinct.to_string()).unwrap();
        let baseline = answers(&[("system_access", "no"), ("service_dependency", "no")]);
        assert_eq!(
            distinct_tiering.tier(DataShared::Personal, &baseline),
            Some(Tier::Medium)
        );
        assert_eq!(
            distinct_tiering.tier(DataShared::SpecialCategory, &baseline),
            Some(Tier::High)
        );

        for invalid in [
            answers(&[]),
            answers(&[("system_access", "no")]),
            answers(&[("system_access", "no"), ("unknown_question", "no")]),
            answers(&[("system_access", "maybe"), ("service_dependency", "no")]),
            answers(&[
                ("system_access", "no"),
                ("service_dependency", "no"),
                ("extra", "yes"),
            ]),
        ] {
            assert_eq!(
                tiering.tier(DataShared::None, &invalid),
                None,
                "invalid answers {invalid:?} must return None"
            );
        }
    }

    #[test]
    fn review_complete_checks_required_examined_kinds_for_each_tier() {
        let tiering = parse(&fixture_json().to_string()).unwrap();

        // Low has no required examined kinds.
        assert!(tiering.review_complete(Tier::Low, &[]));
        assert!(tiering.review_complete(Tier::Low, &[ExaminedKind::Report]));
        assert!(tiering.review_complete(Tier::Low, &[ExaminedKind::Questionnaire]));
        assert!(tiering.review_complete(Tier::Low, &[ExaminedKind::Certificate]));

        // Medium in the fixture requires report or questionnaire.
        assert!(!tiering.review_complete(Tier::Medium, &[]));
        assert!(!tiering.review_complete(Tier::Medium, &[ExaminedKind::Certificate]));
        assert!(tiering.review_complete(Tier::Medium, &[ExaminedKind::Report]));
        assert!(tiering.review_complete(Tier::Medium, &[ExaminedKind::Questionnaire]));
        let mixed_medium = [ExaminedKind::Certificate, ExaminedKind::Questionnaire];
        assert!(tiering.review_complete(Tier::Medium, &mixed_medium));

        // High in the fixture requires report or certificate.
        assert!(!tiering.review_complete(Tier::High, &[]));
        assert!(!tiering.review_complete(Tier::High, &[ExaminedKind::Questionnaire]));
        assert!(tiering.review_complete(Tier::High, &[ExaminedKind::Report]));
        assert!(tiering.review_complete(Tier::High, &[ExaminedKind::Certificate]));
        let mixed_high = [ExaminedKind::Questionnaire, ExaminedKind::Report];
        assert!(tiering.review_complete(Tier::High, &mixed_high));
    }

    #[test]
    fn tier_helpers_compute_next_review_and_report_options_and_requirements() {
        let tiering = parse(&fixture_json().to_string()).unwrap();
        let start = NaiveDate::from_ymd_opt(2026, 1, 15).unwrap();

        assert_eq!(
            tiering.next_review(Tier::High, start),
            NaiveDate::from_ymd_opt(2026, 4, 15)
        );
        assert_eq!(
            tiering.next_review(Tier::Medium, start),
            NaiveDate::from_ymd_opt(2026, 7, 15)
        );
        assert_eq!(
            tiering.next_review(Tier::Low, start),
            NaiveDate::from_ymd_opt(2027, 1, 15)
        );
        assert!(tiering.has_question_option("system_access", "yes"));
        assert!(!tiering.has_question_option("system_access", "maybe"));
        assert!(!tiering.has_question_option("unknown", "yes"));
        assert_eq!(
            tiering.review_must_examine_one_of(Tier::High),
            vec![ExaminedKind::Report, ExaminedKind::Certificate]
        );
        assert!(tiering.review_must_examine_one_of(Tier::Low).is_empty());
    }

    #[test]
    fn tier_allows_omitting_questions_that_cannot_raise_the_baseline() {
        let tiering = parse(&fixture_json().to_string()).unwrap();

        // For Internal (baseline Medium), service_dependency maxes at Medium so it may be omitted,
        // while system_access has an Admin (High) option and stays required.
        assert_eq!(
            tiering.tier(DataShared::Internal, &answers(&[("system_access", "no")])),
            Some(Tier::Medium)
        );
        assert_eq!(
            tiering.tier(
                DataShared::Internal,
                &answers(&[("system_access", "admin")])
            ),
            Some(Tier::High)
        );
        assert_eq!(
            tiering.tier(
                DataShared::Internal,
                &answers(&[("service_dependency", "yes")])
            ),
            None
        );

        // For Personal / SpecialCategory (baseline High), no question can raise the tier further.
        assert_eq!(
            tiering.tier(DataShared::Personal, &answers(&[])),
            Some(Tier::High)
        );
        assert_eq!(
            tiering.tier(DataShared::SpecialCategory, &answers(&[])),
            Some(Tier::High)
        );
        // Unknown question IDs or option IDs are still rejected even when baseline is High.
        assert_eq!(
            tiering.tier(DataShared::Personal, &answers(&[("unknown", "yes")])),
            None
        );
        assert_eq!(
            tiering.tier(
                DataShared::Personal,
                &answers(&[("system_access", "bogus")])
            ),
            None
        );

        // In the shipped rule, both questions cap at Medium so Internal/Personal/SpecialCategory
        // accept empty answers while None still requires both questions.
        let shipped = rule().unwrap();
        assert_eq!(shipped.tier(DataShared::None, &answers(&[])), None);
        assert_eq!(
            shipped.tier(DataShared::Internal, &answers(&[])),
            Some(Tier::Medium)
        );
        assert_eq!(
            shipped.tier(DataShared::Personal, &answers(&[])),
            Some(Tier::High)
        );
    }
}
