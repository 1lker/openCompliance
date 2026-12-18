//! Unit and fixture tests for the Deel connector, client, roster projection, check rule, and
//! offline replay. No test ever calls Deel.

use axum::http::StatusCode;
use serde_json::json;

use super::{
    Config, Failure,
    client::Token,
    observe,
    rules::{self, MissingField, Outcome, PEOPLE_READ_SCOPE, SourceError, WORKER_READ_SCOPE},
    test_support::{ANA, BEN, DAN, FakeDeel, Page, envelope, person, token_file},
};
use crate::connector_contract::{CoverageReason, CoverageState, health::HealthState};

const WORKSPACE: &str = "northwind";

async fn collect(fake: &FakeDeel) -> super::Collected {
    let (_dir, file) = token_file();
    let config = Config::fixture(WORKSPACE, fake.origin.clone(), file);
    observe(&config, super::deadline()).await
}

#[test]
fn token_validation_and_debug_redaction() {
    let token = Token::new("  deel-org-token-123 \n").unwrap();
    assert_eq!(token.as_str(), Some("Bearer deel-org-token-123"));
    assert!(!format!("{token:?}").contains("deel-org-token-123"));

    for bad in [
        "",
        "   ",
        "tok en",
        "tok\ten",
        "tok\nen",
        "tok\x00en",
        "tok\x7fen",
    ] {
        assert!(Token::new(bad).is_none(), "bad token accepted: {bad:?}");
    }
}

#[tokio::test]
async fn redaction_sentinels_and_population_wide_omission_trigger_fields_redacted_while_single_record_omission_does_not()
 {
    let fake = FakeDeel::start().await;

    // 1. Redaction sentinel in work_email ("***", "[REDACTED]", "REDACTED") -> FieldsRedacted.
    for sentinel in ["***", "[REDACTED]", "REDACTED"] {
        fake.clear();
        fake.set(
            0,
            vec![Page::ok(envelope(
                vec![person(
                    ANA,
                    Some("active"),
                    Some("2024-01-01"),
                    None,
                    Some(sentinel),
                )],
                0,
                1,
                1,
            ))],
        );
        let run = collect(&fake).await;
        assert_eq!(
            run.receipt.inputs.people_error,
            Some(SourceError::FieldsRedacted),
            "sentinel {sentinel:?} should trigger FieldsRedacted"
        );
        assert_eq!(
            run.receipt.assessment.outcome,
            Outcome::InsufficientEvidence
        );
        assert_eq!(
            run.receipt.assessment.coverage_reasons,
            vec![CoverageReason::MissingPermission]
        );
        assert!(!rules::roster(&run.receipt.inputs).complete);
    }

    // 2. Population-wide omission of emails/work_email across EVERY person -> FieldsRedacted.
    fake.clear();
    fake.set(
        0,
        vec![Page::ok(envelope(
            vec![
                json!({
                    "id": ANA,
                    "hiring_status": "active",
                    "start_date": "2024-01-01"
                }),
                json!({
                    "id": BEN,
                    "hiring_status": "active",
                    "start_date": "2024-02-01"
                }),
            ],
            0,
            2,
            2,
        ))],
    );
    let omitted_all = collect(&fake).await;
    assert_eq!(
        omitted_all.receipt.inputs.people_error,
        Some(SourceError::FieldsRedacted)
    );
    assert!(
        omitted_all
            .receipt
            .inputs
            .redacted_fields
            .iter()
            .any(|f| f.contains("email"))
    );
    assert_eq!(
        omitted_all.receipt.assessment.outcome,
        Outcome::InsufficientEvidence
    );

    // 3. Multi-page single-record omission: page 1 NotStarted omits `emails` & `start_date`,
    //    page 2 Active carries them -> does NOT abort roster, passes cleanly!
    fake.clear();
    fake.set(
        0,
        vec![Page::ok(envelope(
            vec![json!({
                "id": DAN,
                "hiring_status": "draft"
            })],
            0,
            2,
            1,
        ))],
    );
    fake.set(
        1,
        vec![Page::ok(envelope(
            vec![person(
                ANA,
                Some("active"),
                Some("2024-01-01"),
                None,
                Some("ana@northwind.example"),
            )],
            1,
            2,
            1,
        ))],
    );
    let draft_omitted = collect(&fake).await;
    assert_eq!(draft_omitted.receipt.inputs.people_error, None);
    assert_eq!(draft_omitted.receipt.assessment.outcome, Outcome::Passed);
    assert!(rules::roster(&draft_omitted.receipt.inputs).complete);

    // 4. Single Active person omits `start_date` and `emails` while another person carries them ->
    //    NOT FieldsRedacted; fails `deel.roster-complete@1` with Outcome::Failed naming fields!
    fake.clear();
    fake.set(
        0,
        vec![Page::ok(envelope(
            vec![
                person(
                    ANA,
                    Some("active"),
                    Some("2024-01-01"),
                    None,
                    Some("ana@northwind.example"),
                ),
                json!({
                    "id": BEN,
                    "hiring_status": "active"
                }),
            ],
            0,
            2,
            2,
        ))],
    );
    let active_omitted = collect(&fake).await;
    assert_eq!(active_omitted.receipt.inputs.people_error, None);
    assert_eq!(active_omitted.receipt.assessment.outcome, Outcome::Failed);
    let check = rules::result(
        WORKSPACE,
        &active_omitted.receipt.inputs,
        &active_omitted.receipt.assessment,
        active_omitted.started_at,
    );
    assert_eq!(check.failing_resources().len(), 1);
    assert_eq!(check.failing_resources()[0].id, format!("person/{BEN}"));
    assert_eq!(check.failing_resources()[0].name, BEN);
    let ben = active_omitted
        .receipt
        .assessment
        .people
        .iter()
        .find(|p| p.id == BEN)
        .unwrap();
    assert_eq!(
        ben.missing_fields,
        vec![MissingField::StartDate, MissingField::WorkEmail]
    );
}

#[tokio::test]
async fn http_error_classification_401_403_redirect_404_500_non_json_and_zero_body_echo() {
    let fake = FakeDeel::start().await;

    // 1. Unreadable token file -> TokenUnreadable, Revoked, SourceUnavailable.
    let dir = tempfile::tempdir().unwrap();
    let missing_file = dir.path().join("does-not-exist");
    let bad_cfg = Config::fixture(WORKSPACE, fake.origin.clone(), missing_file);
    let unreadable = observe(&bad_cfg, super::deadline()).await;
    assert_eq!(unreadable.failure, Some(Failure::TokenUnreadable));
    assert_eq!(unreadable.health.state, HealthState::Revoked);
    assert_eq!(unreadable.health.reason, None);
    assert_eq!(
        unreadable.receipt.assessment.coverage_reasons,
        vec![CoverageReason::SourceUnavailable]
    );

    // 2. 401 on page 1 -> TokenRefused, Revoked, SourceUnavailable (NEVER MissingPermission).
    fake.revoke();
    let refused_p1 = collect(&fake).await;
    assert_eq!(refused_p1.failure, Some(Failure::TokenRefused));
    assert_eq!(refused_p1.health.state, HealthState::Revoked);
    assert_eq!(refused_p1.health.reason, None);
    assert_eq!(
        refused_p1.receipt.assessment.coverage_reasons,
        vec![CoverageReason::SourceUnavailable]
    );
    assert!(
        !serde_json::to_string(&rules::result(
            WORKSPACE,
            &refused_p1.receipt.inputs,
            &refused_p1.receipt.assessment,
            refused_p1.started_at,
        ))
        .unwrap()
        .contains("must-never-echo-401")
    );

    // 3. 401 on page 2 -> Revoked, SourceUnavailable (NEVER MissingPermission, NEVER PaginationGap).
    let fake2 = FakeDeel::start().await;
    fake2.set(2, vec![Page::status(StatusCode::UNAUTHORIZED)]);
    let refused_p2 = collect(&fake2).await;
    assert_eq!(refused_p2.failure, None);
    assert_eq!(
        refused_p2.receipt.inputs.people_error,
        Some(SourceError::Authentication)
    );
    assert_eq!(refused_p2.health.state, HealthState::Revoked);
    assert_eq!(refused_p2.health.reason, None);
    assert_eq!(
        refused_p2.receipt.assessment.coverage_reasons,
        vec![CoverageReason::SourceUnavailable]
    );

    // 4. 403 -> ScopeDenied, Degraded, MissingPermission, names people:read and worker:read.
    let fake3 = FakeDeel::start().await;
    fake3.set(0, vec![Page::status(StatusCode::FORBIDDEN)]);
    let forbidden = collect(&fake3).await;
    assert_eq!(
        forbidden.receipt.inputs.people_error,
        Some(SourceError::ScopeDenied)
    );
    assert_eq!(forbidden.health.state, HealthState::Degraded);
    assert_eq!(
        forbidden.receipt.assessment.coverage_reasons,
        vec![CoverageReason::MissingPermission]
    );
    assert_eq!(
        rules::granted(&forbidden.receipt.inputs),
        [
            (PEOPLE_READ_SCOPE, Some(false)),
            (WORKER_READ_SCOPE, Some(false))
        ]
    );
    let forbidden_check = serde_json::to_string(&rules::result(
        WORKSPACE,
        &forbidden.receipt.inputs,
        &forbidden.receipt.assessment,
        forbidden.started_at,
    ))
    .unwrap();
    assert!(forbidden_check.contains("people:read"));
    assert!(forbidden_check.contains("worker:read"));
    assert!(!forbidden_check.contains("synthetic-secret-body-marker"));

    // 5. 302 redirect, 404, 500, and non-JSON on page 1 -> Unavailable / InvalidResponse, zero body echo.
    for (page, expected) in [
        (
            Page::status(StatusCode::FOUND).header("location", "https://evil.example/steal"),
            SourceError::Unavailable,
        ),
        (
            Page::status(StatusCode::NOT_FOUND),
            SourceError::Unavailable,
        ),
        (
            Page::status(StatusCode::INTERNAL_SERVER_ERROR),
            SourceError::Unavailable,
        ),
        (
            Page::raw(StatusCode::OK, "<html>synthetic-secret-body-marker</html>"),
            SourceError::InvalidResponse,
        ),
    ] {
        let f = FakeDeel::start().await;
        f.set(0, vec![page]);
        let run = collect(&f).await;
        assert_eq!(run.receipt.inputs.people_error, Some(expected));
        assert!(!rules::roster(&run.receipt.inputs).complete);
        let check_json = serde_json::to_string(&rules::result(
            WORKSPACE,
            &run.receipt.inputs,
            &run.receipt.assessment,
            run.started_at,
        ))
        .unwrap();
        assert!(!check_json.contains("synthetic-secret-body-marker"));
    }

    // 6. 500 on page 2 -> PaginationGap, keeps page 1 items in receipt only, roster incomplete.
    let fake_p2 = FakeDeel::start().await;
    fake_p2.set(2, vec![Page::status(StatusCode::INTERNAL_SERVER_ERROR)]);
    let gap = collect(&fake_p2).await;
    assert_eq!(
        gap.receipt.inputs.people_error,
        Some(SourceError::PaginationGap)
    );
    assert_eq!(gap.receipt.inputs.people.len(), 2);
    assert_eq!(gap.receipt.assessment.coverage, CoverageState::Partial);
    assert!(!rules::roster(&gap.receipt.inputs).complete);
}
