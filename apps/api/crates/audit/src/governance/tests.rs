use chrono::NaiveDate;

use super::{
    cadence::{CadenceState, compute_state},
    management_reviews::{ReviewInputItem, ReviewInputStatus, normalize_inputs},
};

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
