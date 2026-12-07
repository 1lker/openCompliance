use chrono::NaiveDate;

use super::{
    cadence::{CadenceState, add_days, add_months, compute_state},
    constants::MANAGEMENT_REVIEW_AGENDA_ITEMS,
    management_reviews::{
        ReviewInputItem, ReviewInputStatus, incomplete_input_keys, normalize_inputs,
    },
    normalize_framework_codes, normalize_id_list,
};
use crate::remediation_tasks::Severity;

#[test]
fn cadence_state_without_due_soon_window_never_invents_due_soon() {
    let today = NaiveDate::from_ymd_opt(2026, 6, 15).unwrap();
    assert_eq!(compute_state(None, today, None), CadenceState::NotSet);
    assert_eq!(compute_state(None, today, Some(14)), CadenceState::NotSet);
    assert_eq!(
        compute_state(NaiveDate::from_ymd_opt(2026, 6, 14), today, None),
        CadenceState::Overdue
    );
    assert_eq!(
        compute_state(NaiveDate::from_ymd_opt(2026, 6, 15), today, None),
        CadenceState::Upcoming
    );
    assert_eq!(
        compute_state(NaiveDate::from_ymd_opt(2026, 6, 16), today, None),
        CadenceState::Upcoming
    );
}

#[test]
fn cadence_state_respects_operator_due_soon_window() {
    let today = NaiveDate::from_ymd_opt(2026, 6, 15).unwrap();
    assert_eq!(
        compute_state(NaiveDate::from_ymd_opt(2026, 6, 14), today, Some(14)),
        CadenceState::Overdue
    );
    assert_eq!(
        compute_state(NaiveDate::from_ymd_opt(2026, 6, 15), today, Some(14)),
        CadenceState::DueSoon
    );
    assert_eq!(
        compute_state(NaiveDate::from_ymd_opt(2026, 6, 29), today, Some(14)),
        CadenceState::DueSoon
    );
    assert_eq!(
        compute_state(NaiveDate::from_ymd_opt(2026, 6, 30), today, Some(14)),
        CadenceState::Upcoming
    );

    // Single-day due-soon window (0 days: only today itself is due soon).
    assert_eq!(
        compute_state(NaiveDate::from_ymd_opt(2026, 6, 14), today, Some(0)),
        CadenceState::Overdue
    );
    assert_eq!(
        compute_state(NaiveDate::from_ymd_opt(2026, 6, 15), today, Some(0)),
        CadenceState::DueSoon
    );
    assert_eq!(
        compute_state(NaiveDate::from_ymd_opt(2026, 6, 16), today, Some(0)),
        CadenceState::Upcoming
    );
}

#[test]
fn add_months_uses_checked_calendar_arithmetic() {
    let jan_31 = NaiveDate::from_ymd_opt(2026, 1, 31).unwrap();
    assert_eq!(add_months(jan_31, 1), NaiveDate::from_ymd_opt(2026, 2, 28));
    assert_eq!(add_months(jan_31, 12), NaiveDate::from_ymd_opt(2027, 1, 31));
    assert_eq!(
        add_months(jan_31, 240),
        NaiveDate::from_ymd_opt(2046, 1, 31)
    );
    assert_eq!(add_months(jan_31, -1), None);
    let max_year = NaiveDate::from_ymd_opt(9999, 12, 1).unwrap();
    assert_eq!(add_months(max_year, 12), None);
}

#[test]
fn add_days_uses_checked_calendar_arithmetic() {
    let day = NaiveDate::from_ymd_opt(2026, 6, 15).unwrap();
    assert_eq!(add_days(day, 30), NaiveDate::from_ymd_opt(2026, 7, 15));
    assert_eq!(add_days(day, 5000), NaiveDate::from_ymd_opt(2040, 2, 22));
    assert_eq!(add_days(day, -1), None);
    assert_eq!(add_days(day, 5_000_000), None);
    let max_day = NaiveDate::from_ymd_opt(9999, 12, 31).unwrap();
    assert_eq!(add_days(max_day, 1), None);
}

#[test]
fn management_review_inputs_normalize_all_eight_clause_932_keys() {
    let normalized = normalize_inputs(&[ReviewInputItem {
        key: " prior_actions ".to_owned(),
        status: ReviewInputStatus::Addressed,
        summary: Some("  Reviewed all prior actions.  ".to_owned()),
        not_applicable_reason: Some("ignored when addressed".to_owned()),
    }])
    .ok()
    .expect("valid review input normalizes");
    assert_eq!(normalized.len(), MANAGEMENT_REVIEW_AGENDA_ITEMS.len());
    assert_eq!(normalized[0].key, "prior_actions");
    assert_eq!(normalized[0].status, ReviewInputStatus::Addressed);
    assert_eq!(
        normalized[0].summary.as_deref(),
        Some("Reviewed all prior actions.")
    );
    assert_eq!(normalized[0].not_applicable_reason, None);
    for item in &normalized[1..] {
        assert_eq!(item.status, ReviewInputStatus::Pending);
    }
    assert_eq!(incomplete_input_keys(&normalized).len(), 7);
}

#[test]
fn management_review_inputs_refuse_unknown_duplicate_or_unexplained_items() {
    assert!(
        normalize_inputs(&[ReviewInputItem {
            key: "unknown_clause".to_owned(),
            status: ReviewInputStatus::Pending,
            summary: None,
            not_applicable_reason: None,
        }])
        .is_err()
    );

    assert!(
        normalize_inputs(&[
            ReviewInputItem {
                key: "prior_actions".to_owned(),
                status: ReviewInputStatus::Pending,
                summary: None,
                not_applicable_reason: None,
            },
            ReviewInputItem {
                key: "prior_actions".to_owned(),
                status: ReviewInputStatus::Pending,
                summary: None,
                not_applicable_reason: None,
            },
        ])
        .is_err()
    );

    // Addressed requires summary
    assert!(
        normalize_inputs(&[ReviewInputItem {
            key: "prior_actions".to_owned(),
            status: ReviewInputStatus::Addressed,
            summary: Some("   ".to_owned()),
            not_applicable_reason: None,
        }])
        .is_err()
    );

    // NotApplicable requires reason
    assert!(
        normalize_inputs(&[ReviewInputItem {
            key: "supplier_security".to_owned(),
            status: ReviewInputStatus::NotApplicable,
            summary: None,
            not_applicable_reason: Some("".to_owned()),
        }])
        .is_err()
    );
}

#[test]
fn management_review_completion_requires_every_input_addressed_or_explained_na() {
    let all_complete: Vec<ReviewInputItem> = MANAGEMENT_REVIEW_AGENDA_ITEMS
        .iter()
        .enumerate()
        .map(|(index, def)| {
            if index == 6 {
                ReviewInputItem {
                    key: def.key.to_owned(),
                    status: ReviewInputStatus::NotApplicable,
                    summary: None,
                    not_applicable_reason: Some("No third-party suppliers in scope".to_owned()),
                }
            } else {
                ReviewInputItem {
                    key: def.key.to_owned(),
                    status: ReviewInputStatus::Addressed,
                    summary: Some("Reviewed in meeting".to_owned()),
                    not_applicable_reason: None,
                }
            }
        })
        .collect();
    let normalized = normalize_inputs(&all_complete)
        .ok()
        .expect("all eight inputs normalize");
    assert!(incomplete_input_keys(&normalized).is_empty());

    let mut missing_reason = normalized.clone();
    missing_reason[6].not_applicable_reason = Some("   ".to_owned());
    assert_eq!(
        incomplete_input_keys(&missing_reason),
        vec!["supplier_security".to_owned()]
    );
}

#[test]
fn nonconformity_severity_defaults_match_remediation_constants() {
    let discovered = NaiveDate::from_ymd_opt(2026, 1, 1).unwrap();
    assert_eq!(
        Severity::Critical.default_due_on_date(discovered),
        NaiveDate::from_ymd_opt(2026, 1, 31)
    );
    assert_eq!(
        Severity::High.default_due_on_date(discovered),
        NaiveDate::from_ymd_opt(2026, 1, 31)
    );
    assert_eq!(
        Severity::Medium.default_due_on_date(discovered),
        NaiveDate::from_ymd_opt(2026, 4, 1)
    );
    assert_eq!(
        Severity::Low.default_due_on_date(discovered),
        NaiveDate::from_ymd_opt(2026, 6, 30)
    );
}

#[test]
fn id_and_framework_code_lists_are_sorted_and_deduplicated() {
    let ids = normalize_id_list(
        &[
            "10".to_owned(),
            "2".to_owned(),
            "10".to_owned(),
            "5".to_owned(),
        ],
        10,
    )
    .ok()
    .expect("valid id list normalizes");
    assert_eq!(ids, vec![2, 5, 10]);

    let codes = normalize_framework_codes(&[
        " iso-iec-27001:2022 ".to_owned(),
        "aicpa-soc2-security:2017".to_owned(),
        "iso-iec-27001:2022".to_owned(),
    ])
    .ok()
    .expect("valid framework codes normalize");
    assert_eq!(
        codes,
        vec![
            "aicpa-soc2-security:2017".to_owned(),
            "iso-iec-27001:2022".to_owned()
        ]
    );
}
