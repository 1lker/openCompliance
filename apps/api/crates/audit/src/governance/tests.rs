use super::management_reviews::{ReviewInputItem, ReviewInputStatus, normalize_inputs};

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
