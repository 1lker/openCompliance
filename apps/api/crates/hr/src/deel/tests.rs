//! Unit and fixture tests for the Deel connector, client, roster projection, check rule, and
//! offline replay. No test ever calls Deel.

use std::time::Duration;

use axum::http::StatusCode;
use chrono::{NaiveDate, Utc};
use open_compliance_google_workspace::BACKOFF_DOUBLINGS;
use serde_json::json;

use super::{
    Config, Failure,
    client::{API_VERSION, REQUEST_SPACING, Token, parse_exact_non_negative_usize},
    observe,
    rules::{
        self, DeelPerson, Inputs, MissingField, Outcome, PEOPLE_READ_SCOPE, RULE, Receipt,
        SourceError, WORKER_READ_SCOPE,
    },
    test_support::{ANA, API_TOKEN, BEN, CLEO, DAN, FakeDeel, Page, envelope, person, token_file},
};
use crate::{
    access::AccessPolicy,
    connector_contract::{CoverageReason, CoverageState, health::HealthState, portable},
    hr_roster::Status,
};

const WORKSPACE: &str = "northwind";

fn lookup<'a>(entries: &'a [(&'a str, &'a str)]) -> impl Fn(&str) -> Option<String> + 'a {
    move |key| {
        entries
            .iter()
            .find(|(k, _)| *k == key)
            .map(|(_, v)| (*v).to_owned())
    }
}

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

#[test]
fn exact_non_negative_usize_accepts_integers_and_integer_floats_and_rejects_fractions_and_negatives()
 {
    assert_eq!(parse_exact_non_negative_usize(&json!(0)), Some(0));
    assert_eq!(parse_exact_non_negative_usize(&json!(100)), Some(100));
    assert_eq!(parse_exact_non_negative_usize(&json!(0.0)), Some(0));
    assert_eq!(parse_exact_non_negative_usize(&json!(100.0)), Some(100));

    for invalid in [
        json!(-1),
        json!(-1.0),
        json!(100.5),
        json!(0.1),
        json!(1e30),
        json!("100"),
        json!(null),
        json!(true),
    ] {
        assert_eq!(
            parse_exact_non_negative_usize(&invalid),
            None,
            "invalid number accepted: {invalid:?}"
        );
    }
}

#[test]
fn config_loading_enforces_oidc_non_demo_and_required_settings() {
    let shared = AccessPolicy::new("https://compliance.example", false, false).unwrap();
    let demo = AccessPolicy::new("http://127.0.0.1:3000", true, true).unwrap();

    // Unconfigured -> Ok(None).
    assert!(
        Config::from_settings(&shared, true, lookup(&[]))
            .unwrap()
            .is_none()
    );

    // Public demo refused.
    assert!(
        Config::from_settings(
            &demo,
            true,
            lookup(&[
                ("OPEN_COMPLIANCE_DEEL_WORKSPACE", "northwind"),
                ("OPEN_COMPLIANCE_DEEL_TOKEN_FILE", "/run/secrets/deel"),
            ]),
        )
        .is_err()
    );

    // Without shared OIDC sign-in refused.
    assert!(
        Config::from_settings(
            &shared,
            false,
            lookup(&[
                ("OPEN_COMPLIANCE_DEEL_WORKSPACE", "northwind"),
                ("OPEN_COMPLIANCE_DEEL_TOKEN_FILE", "/run/secrets/deel"),
            ]),
        )
        .is_err()
    );

    // Demo workspace ID refused.
    assert!(
        Config::from_settings(
            &shared,
            true,
            lookup(&[
                ("OPEN_COMPLIANCE_DEEL_WORKSPACE", "demo"),
                ("OPEN_COMPLIANCE_DEEL_TOKEN_FILE", "/run/secrets/deel"),
            ]),
        )
        .is_err()
    );

    // Missing or blank token file refused.
    assert!(
        Config::from_settings(
            &shared,
            true,
            lookup(&[("OPEN_COMPLIANCE_DEEL_WORKSPACE", "northwind")]),
        )
        .is_err()
    );
    assert!(
        Config::from_settings(
            &shared,
            true,
            lookup(&[
                ("OPEN_COMPLIANCE_DEEL_WORKSPACE", "northwind"),
                ("OPEN_COMPLIANCE_DEEL_TOKEN_FILE", "   "),
            ]),
        )
        .is_err()
    );

    // Valid config loads and never leaks token file path in Debug.
    let loaded = Config::from_settings(
        &shared,
        true,
        lookup(&[
            ("OPEN_COMPLIANCE_DEEL_WORKSPACE", "northwind"),
            (
                "OPEN_COMPLIANCE_DEEL_TOKEN_FILE",
                "/run/secrets/deel-super-secret",
            ),
        ]),
    )
    .unwrap()
    .unwrap();
    assert_eq!(loaded.workspace(), "northwind");
    let debug = format!("{loaded:?}");
    assert!(debug.contains("northwind"));
    assert!(!debug.contains("deel-super-secret"));
}

#[tokio::test]
async fn complete_offset_paged_roster_passes_omits_limit_and_discards_personal_pii() {
    let fake = FakeDeel::start().await;
    let collected = collect(&fake).await;

    assert_eq!(collected.failure, None);
    assert_eq!(collected.health.state, HealthState::Verified);
    assert_eq!(collected.receipt.assessment.outcome, Outcome::Passed);
    assert!(collected.receipt.assessment.roster_complete);
    assert_eq!(collected.receipt.assessment.total_people, 4);
    assert_eq!(collected.receipt.assessment.active, 2);
    assert_eq!(collected.receipt.assessment.leavers, 1);
    assert_eq!(collected.receipt.assessment.not_started, 1);
    assert_eq!(collected.receipt.assessment.other, 0);
    assert_eq!(collected.receipt.assessment.people_with_missing_fields, 0);

    // Confirm Bearer auth, pinned X-Version header, offset=0 then offset=2, and zero `limit` parameter.
    assert_eq!(
        fake.observed_auth_headers(),
        vec![format!("Bearer {API_TOKEN}"), format!("Bearer {API_TOKEN}")]
    );
    assert_eq!(
        fake.observed_version_headers(),
        vec![API_VERSION.to_owned(), API_VERSION.to_owned()]
    );
    let queries = fake.observed_queries();
    assert_eq!(queries.len(), 2);
    assert_eq!(queries[0].get("offset").map(String::as_str), Some("0"));
    assert_eq!(queries[1].get("offset").map(String::as_str), Some("2"));
    assert!(queries.iter().all(|q| !q.contains_key("limit")));

    // Confirm roster projection & joiners_and_leavers.
    let roster = rules::roster(&collected.receipt.inputs);
    assert!(roster.complete);
    assert_eq!(roster.people.len(), 4);
    let cleo = roster.people.iter().find(|p| p.id == CLEO).unwrap();
    assert_eq!(cleo.status, Status::Leaver);
    assert_eq!(cleo.end_date, NaiveDate::from_ymd_opt(2026, 2, 27));
    assert_eq!(cleo.work_email.as_deref(), Some("cleo@northwind.example"));
    assert_eq!(cleo.manager_id.as_deref(), Some(ANA));
    assert_eq!(cleo.department.as_deref(), Some("Engineering"));
    assert_eq!(cleo.title.as_deref(), Some("Engineer"));

    let dan = roster.people.iter().find(|p| p.id == DAN).unwrap();
    assert_eq!(dan.status, Status::NotStarted);
    assert_eq!(dan.work_email, None);

    let window = roster
        .joiners_and_leavers(
            NaiveDate::from_ymd_opt(2026, 1, 1).unwrap(),
            NaiveDate::from_ymd_opt(2026, 3, 31).unwrap(),
        )
        .unwrap();
    assert_eq!(window.joiners.len(), 1);
    assert_eq!(window.joiners[0].id, BEN);
    assert_eq!(window.leavers.len(), 1);
    assert_eq!(window.leavers[0].id, CLEO);

    // Scopes granted: both people:read and worker:read granted.
    assert_eq!(
        rules::granted(&collected.receipt.inputs),
        [
            (PEOPLE_READ_SCOPE, Some(true)),
            (WORKER_READ_SCOPE, Some(true))
        ]
    );

    // Zero token or personal PII anywhere in receipt, roster, or check result.
    let check = rules::result(
        WORKSPACE,
        &collected.receipt.inputs,
        &collected.receipt.assessment,
        collected.started_at,
    );
    for text in [
        serde_json::to_string(&collected.receipt).unwrap(),
        serde_json::to_string(&roster).unwrap(),
        serde_json::to_string(&check).unwrap(),
    ] {
        assert!(!text.contains(API_TOKEN));
        assert!(!text.contains("personal-never-store@example.com"));
        assert!(!text.contains("1991-04-12"));
        assert!(!text.contains("42 Private Road"));
        assert!(!text.contains("195000"));
        assert!(!text.contains("999-88-7777"));
    }
}

#[tokio::test]
async fn all_hiring_status_and_person_status_values_map_accurately_and_unknown_fails() {
    let fake = FakeDeel::start().await;
    let mut rows = Vec::new();
    for (idx, status) in ["active", "onboarded", "offboarding"].iter().enumerate() {
        rows.push(person(
            &format!("act-{idx}"),
            Some(status),
            Some("2025-01-10"),
            None,
            Some(&format!("act{idx}@northwind.example")),
        ));
    }
    for (idx, status) in [
        "pending_invite",
        "draft",
        "invited",
        "onboarding",
        "onboarding_at_risk",
        "onboarding_overdue",
        "in_review",
        "quote_requires_changes",
    ]
    .iter()
    .enumerate()
    {
        rows.push(person(&format!("ns-{idx}"), Some(status), None, None, None));
    }
    for (idx, status) in ["inactive", "terminated"].iter().enumerate() {
        rows.push(person(
            &format!("lv-{idx}"),
            Some(status),
            Some("2023-01-01"),
            Some("2026-02-01"),
            Some(&format!("lv{idx}@northwind.example")),
        ));
    }
    // person_status fallback when hiring_status is null.
    rows.push(json!({
        "id": "ps-active",
        "hiring_status": null,
        "person_status": "ACTIVE",
        "start_date": "2024-03-01",
        "emails": [{ "type": "work", "value": "psa@northwind.example" }]
    }));
    rows.push(json!({
        "id": "ps-ns",
        "hiring_status": null,
        "person_status": "NOT_STARTED",
        "start_date": null,
        "emails": []
    }));
    rows.push(json!({
        "id": "ps-inactive",
        "hiring_status": null,
        "person_status": "INACTIVE",
        "start_date": "2022-01-01",
        "completion_date": "2025-12-31",
        "emails": []
    }));

    let total = rows.len();
    fake.clear();
    fake.set(0, vec![Page::ok(envelope(rows, 0, total, total))]);

    let collected = collect(&fake).await;
    assert_eq!(collected.receipt.assessment.outcome, Outcome::Passed);
    assert_eq!(collected.receipt.assessment.active, 4);
    assert_eq!(collected.receipt.assessment.not_started, 9);
    assert_eq!(collected.receipt.assessment.leavers, 3);
    assert_eq!(collected.receipt.assessment.other, 0);

    // Unrecognized non-empty status MUST map to Status::Other and fail `status` (never silently pass).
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
                person(
                    BEN,
                    Some("future_custom_status"),
                    Some("2024-02-01"),
                    None,
                    Some("ben@northwind.example"),
                ),
            ],
            0,
            2,
            2,
        ))],
    );
    let unknown = collect(&fake).await;
    assert_eq!(unknown.receipt.assessment.outcome, Outcome::Failed);
    assert_eq!(unknown.receipt.assessment.other, 1);
    assert_eq!(unknown.receipt.assessment.people_with_missing_fields, 1);
    let ben = unknown
        .receipt
        .assessment
        .people
        .iter()
        .find(|p| p.id == BEN)
        .unwrap();
    assert_eq!(ben.status, Status::Other);
    assert_eq!(ben.source_status, "future_custom_status");
    assert_eq!(ben.missing_fields, vec![MissingField::Status]);

    // Missing both hiring_status and person_status (when another person carries status) -> Failed naming `status`.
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
                person(
                    BEN,
                    None,
                    Some("2024-02-01"),
                    None,
                    Some("ben@northwind.example"),
                ),
            ],
            0,
            2,
            2,
        ))],
    );
    let missing_status = collect(&fake).await;
    assert_eq!(missing_status.receipt.assessment.outcome, Outcome::Failed);
    let ben = missing_status
        .receipt
        .assessment
        .people
        .iter()
        .find(|p| p.id == BEN)
        .unwrap();
    assert_eq!(ben.status, Status::Other);
    assert_eq!(ben.missing_fields, vec![MissingField::Status]);
}

#[tokio::test]
async fn active_missing_start_date_or_work_email_fails_and_personal_email_is_never_used() {
    let fake = FakeDeel::start().await;
    fake.clear();
    fake.set(
        0,
        vec![Page::ok(envelope(
            vec![
                // Active person with ONLY personal email and no start_date.
                person(ANA, Some("active"), None, None, None),
                // Active person with explicit work_email fallback in employments[] (ignoring non-work `email`).
                json!({
                    "id": BEN,
                    "hiring_status": "active",
                    "start_date": "2025-04-01",
                    "emails": [{ "type": "personal", "value": "ben-home@example.com" }],
                    "employments": [
                        {
                            "hiring_status": "active",
                            "email": "ignored-non-work@example.com",
                            "work_email": "ben@northwind.example",
                            "job_title": "Staff Engineer"
                        }
                    ]
                }),
                // Active person with only `employments[].email` (no `work_email`) -> still fails work_email!
                json!({
                    "id": CLEO,
                    "hiring_status": "active",
                    "start_date": "2025-05-01",
                    "emails": [{ "type": "personal", "value": "cleo-home@example.com" }],
                    "employments": [
                        {
                            "hiring_status": "active",
                            "email": "cleo-non-work@example.com"
                        }
                    ]
                }),
            ],
            0,
            3,
            3,
        ))],
    );

    let collected = collect(&fake).await;
    assert_eq!(collected.receipt.assessment.outcome, Outcome::Failed);
    assert!(collected.receipt.assessment.roster_complete);
    assert_eq!(collected.receipt.assessment.people_with_missing_fields, 2);

    let ana = collected
        .receipt
        .assessment
        .people
        .iter()
        .find(|p| p.id == ANA)
        .unwrap();
    assert_eq!(
        ana.missing_fields,
        vec![MissingField::StartDate, MissingField::WorkEmail]
    );
    assert_eq!(ana.work_email, None);

    let ben = collected
        .receipt
        .assessment
        .people
        .iter()
        .find(|p| p.id == BEN)
        .unwrap();
    assert!(ben.missing_fields.is_empty());
    assert_eq!(ben.work_email.as_deref(), Some("ben@northwind.example"));

    let cleo = collected
        .receipt
        .assessment
        .people
        .iter()
        .find(|p| p.id == CLEO)
        .unwrap();
    assert_eq!(cleo.missing_fields, vec![MissingField::WorkEmail]);
    assert_eq!(cleo.work_email, None);

    let receipt_json = serde_json::to_string(&collected.receipt).unwrap();
    assert!(!receipt_json.contains("ben-home@example.com"));
    assert!(!receipt_json.contains("cleo-home@example.com"));
    assert!(!receipt_json.contains("cleo-non-work@example.com"));
    assert!(!receipt_json.contains("ignored-non-work@example.com"));
}

#[tokio::test]
async fn rehire_keeps_active_start_date_clears_historical_and_stale_end_dates_and_extracts_leaver_employment_end_date()
 {
    let fake = FakeDeel::start().await;
    fake.clear();
    fake.set(
        0,
        vec![Page::ok(envelope(
            vec![
                // Active rehire with historical ended employment + active rehire employment.
                json!({
                    "id": ANA,
                    "hiring_status": "active",
                    "emails": [],
                    "employments": [
                        {
                            "hiring_status": "inactive",
                            "contract_status": "completed",
                            "start_date": "2021-01-10",
                            "termination_last_day": "2023-06-30",
                            "work_email": "ana-old@northwind.example",
                            "job_title": "Junior Engineer"
                        },
                        {
                            "hiring_status": "active",
                            "contract_status": "in_progress",
                            "start_date": "2025-09-01",
                            "work_email": "ana@northwind.example",
                            "job_title": "Principal Engineer"
                        }
                    ]
                }),
                // Active rehire with stale top-level termination_last_day < start_date.
                json!({
                    "id": BEN,
                    "hiring_status": "active",
                    "start_date": "2025-10-01",
                    "termination_last_day": "2024-01-15",
                    "emails": [{ "type": "WORK", "value": "ben@northwind.example" }]
                }),
                // Leaver whose termination_last_day is only on an ended employment.
                json!({
                    "id": CLEO,
                    "hiring_status": "terminated",
                    "emails": [{ "type": "work", "value": "cleo@northwind.example" }],
                    "employments": [
                        {
                            "hiring_status": "terminated",
                            "start_date": "2022-03-01",
                            "termination_last_day": "2026-02-20"
                        }
                    ]
                }),
            ],
            0,
            3,
            3,
        ))],
    );

    let collected = collect(&fake).await;
    assert_eq!(collected.receipt.assessment.outcome, Outcome::Passed);
    let roster = rules::roster(&collected.receipt.inputs);
    assert!(roster.complete);

    let ana = roster.people.iter().find(|p| p.id == ANA).unwrap();
    assert_eq!(ana.status, Status::Active);
    assert_eq!(ana.start_date, NaiveDate::from_ymd_opt(2025, 9, 1));
    assert_eq!(ana.end_date, None);
    assert_eq!(ana.work_email.as_deref(), Some("ana@northwind.example"));
    assert_eq!(ana.title.as_deref(), Some("Principal Engineer"));

    let ben = roster.people.iter().find(|p| p.id == BEN).unwrap();
    assert_eq!(ben.status, Status::Active);
    assert_eq!(ben.start_date, NaiveDate::from_ymd_opt(2025, 10, 1));
    assert_eq!(ben.end_date, None);

    let cleo = roster.people.iter().find(|p| p.id == CLEO).unwrap();
    assert_eq!(cleo.status, Status::Leaver);
    assert_eq!(cleo.start_date, NaiveDate::from_ymd_opt(2022, 3, 1));
    assert_eq!(cleo.end_date, NaiveDate::from_ymd_opt(2026, 2, 20));

    // Neither active rehire appears in leavers for 2020..2027.
    let window = roster
        .joiners_and_leavers(
            NaiveDate::from_ymd_opt(2020, 1, 1).unwrap(),
            NaiveDate::from_ymd_opt(2027, 12, 31).unwrap(),
        )
        .unwrap();
    assert_eq!(window.leavers.len(), 1);
    assert_eq!(window.leavers[0].id, CLEO);
}

#[tokio::test]
async fn empty_listing_is_insufficient_evidence_with_incomplete_roster() {
    let fake = FakeDeel::start().await;
    fake.clear();
    fake.set(0, vec![Page::ok(envelope(Vec::new(), 0, 0, 100))]);

    let collected = collect(&fake).await;
    assert_eq!(collected.failure, None);
    assert_eq!(collected.health.state, HealthState::Verified);
    assert_eq!(
        collected.receipt.assessment.outcome,
        Outcome::InsufficientEvidence
    );
    assert_eq!(
        collected.receipt.assessment.coverage,
        CoverageState::Complete
    );
    assert!(!collected.receipt.assessment.roster_complete);
    let roster = rules::roster(&collected.receipt.inputs);
    assert!(!roster.complete);
    assert!(roster.people.is_empty());
}

#[tokio::test]
async fn float_page_metadata_max_seen_totals_offset_mismatch_and_max_pages_ceiling() {
    let fake = FakeDeel::start().await;

    // 1. Exact float page.total_rows (2.0) and items_per_page (2.0) succeed cleanly.
    fake.clear();
    fake.set(
        0,
        vec![Page::ok(json!({
            "data": [
                person(
                    ANA,
                    Some("active"),
                    Some("2024-01-01"),
                    None,
                    Some("ana@northwind.example"),
                ),
                person(
                    BEN,
                    Some("active"),
                    Some("2024-02-01"),
                    None,
                    Some("ben@northwind.example"),
                ),
            ],
            "page": { "offset": 0.0, "total_rows": 2.0, "items_per_page": 2.0 }
        }))],
    );
    let exact_float = collect(&fake).await;
    assert_eq!(exact_float.receipt.assessment.outcome, Outcome::Passed);

    // 2. Fractional total_rows (2.5) -> InvalidResponse.
    fake.clear();
    fake.set(
        0,
        vec![Page::ok(json!({
            "data": [person(
                ANA,
                Some("active"),
                Some("2024-01-01"),
                None,
                Some("ana@northwind.example"),
            )],
            "page": { "offset": 0, "total_rows": 2.5, "items_per_page": 1 }
        }))],
    );
    let fractional = collect(&fake).await;
    assert_eq!(
        fractional.receipt.inputs.people_error,
        Some(SourceError::InvalidResponse)
    );
    assert_eq!(
        fractional.receipt.assessment.outcome,
        Outcome::InsufficientEvidence
    );

    // 3. Mid-pagination shrinking total_rows: page 1 claims 4, page 2 claims 3 -> distinct 3 < max 4 -> PaginationGap.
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
                person(
                    BEN,
                    Some("active"),
                    Some("2024-02-01"),
                    None,
                    Some("ben@northwind.example"),
                ),
            ],
            0,
            4,
            2,
        ))],
    );
    fake.set(
        2,
        vec![Page::ok(envelope(
            vec![person(
                CLEO,
                Some("active"),
                Some("2024-03-01"),
                None,
                Some("cleo@northwind.example"),
            )],
            2,
            3,
            2,
        ))],
    );
    let shrunk = collect(&fake).await;
    assert_eq!(
        shrunk.receipt.inputs.people_error,
        Some(SourceError::PaginationGap)
    );
    assert!(!rules::roster(&shrunk.receipt.inputs).complete);

    // 4. Empty page while fetched < max_seen_total -> PaginationGap.
    fake.clear();
    fake.set(
        0,
        vec![Page::ok(envelope(
            vec![person(
                ANA,
                Some("active"),
                Some("2024-01-01"),
                None,
                Some("ana@northwind.example"),
            )],
            0,
            3,
            1,
        ))],
    );
    fake.set(1, vec![Page::ok(envelope(Vec::new(), 1, 3, 1))]);
    let empty_mid = collect(&fake).await;
    assert_eq!(
        empty_mid.receipt.inputs.people_error,
        Some(SourceError::PaginationGap)
    );

    // 5. Repeated response page.offset (server ignores ?offset=1 and returns offset=0) -> InvalidResponse.
    fake.clear();
    fake.set(
        0,
        vec![Page::ok(envelope(
            vec![person(
                ANA,
                Some("active"),
                Some("2024-01-01"),
                None,
                Some("ana@northwind.example"),
            )],
            0,
            2,
            1,
        ))],
    );
    fake.set(
        1,
        vec![Page::ok(envelope(
            vec![person(
                BEN,
                Some("active"),
                Some("2024-02-01"),
                None,
                Some("ben@northwind.example"),
            )],
            0, // repeated offset!
            2,
            1,
        ))],
    );
    let repeated_offset = collect(&fake).await;
    assert_eq!(
        repeated_offset.receipt.inputs.people_error,
        Some(SourceError::InvalidResponse)
    );

    // 6. MAX_PAGES ceiling stops runaway pagination cleanly with PaginationGap.
    fake.clear();
    fake.set(
        0,
        vec![Page::ok(envelope(
            vec![person(
                ANA,
                Some("active"),
                Some("2024-01-01"),
                None,
                Some("ana@northwind.example"),
            )],
            0,
            3,
            1,
        ))],
    );
    fake.set(
        1,
        vec![Page::ok(envelope(
            vec![person(
                BEN,
                Some("active"),
                Some("2024-02-01"),
                None,
                Some("ben@northwind.example"),
            )],
            1,
            3,
            1,
        ))],
    );
    fake.set(
        2,
        vec![Page::ok(envelope(
            vec![person(
                CLEO,
                Some("active"),
                Some("2024-03-01"),
                None,
                Some("cleo@northwind.example"),
            )],
            2,
            3,
            1,
        ))],
    );
    let (_dir, file) = token_file();
    let capped = Config::fixture_with_max_pages(WORKSPACE, fake.origin.clone(), file, 2);
    let capped_run = observe(&capped, super::deadline()).await;
    assert_eq!(
        capped_run.receipt.inputs.people_error,
        Some(SourceError::PaginationGap)
    );
    assert_eq!(fake.hits(2), 0);
}

#[tokio::test]
async fn contradictory_pagination_total_rows_below_page_len_fails_closed() {
    let fake = FakeDeel::start().await;

    // 1. page.total_rows == 0 with non-empty data must never fail open as Passed / complete.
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
                person(
                    BEN,
                    Some("active"),
                    Some("2024-02-01"),
                    None,
                    Some("ben@northwind.example"),
                ),
            ],
            0,
            0,
            2,
        ))],
    );
    let zero_total = collect(&fake).await;
    assert_eq!(
        zero_total.receipt.inputs.people_error,
        Some(SourceError::InvalidResponse)
    );
    assert_eq!(
        zero_total.receipt.assessment.outcome,
        Outcome::InsufficientEvidence
    );
    assert!(!zero_total.receipt.assessment.roster_complete);
    assert!(!rules::roster(&zero_total.receipt.inputs).complete);

    // 2. page.total_rows < data.len() on page 1 (total_rows=1 with 2 rows) -> InvalidResponse.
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
                person(
                    BEN,
                    Some("active"),
                    Some("2024-02-01"),
                    None,
                    Some("ben@northwind.example"),
                ),
            ],
            0,
            1,
            2,
        ))],
    );
    let under_total = collect(&fake).await;
    assert_eq!(
        under_total.receipt.inputs.people_error,
        Some(SourceError::InvalidResponse)
    );
    assert_eq!(
        under_total.receipt.assessment.outcome,
        Outcome::InsufficientEvidence
    );
    assert!(!under_total.receipt.assessment.roster_complete);
    assert!(!rules::roster(&under_total.receipt.inputs).complete);

    // 3. page.total_rows < data.len() on page 2 maps to PaginationGap and fails closed.
    fake.clear();
    fake.set(
        0,
        vec![Page::ok(envelope(
            vec![person(
                ANA,
                Some("active"),
                Some("2024-01-01"),
                None,
                Some("ana@northwind.example"),
            )],
            0,
            3,
            1,
        ))],
    );
    fake.set(
        1,
        vec![Page::ok(envelope(
            vec![
                person(
                    BEN,
                    Some("active"),
                    Some("2024-02-01"),
                    None,
                    Some("ben@northwind.example"),
                ),
                person(
                    CLEO,
                    Some("active"),
                    Some("2024-03-01"),
                    None,
                    Some("cleo@northwind.example"),
                ),
            ],
            1,
            1,
            2,
        ))],
    );
    let page2_under = collect(&fake).await;
    assert_eq!(
        page2_under.receipt.inputs.people_error,
        Some(SourceError::PaginationGap)
    );
    assert_eq!(
        page2_under.receipt.assessment.outcome,
        Outcome::InsufficientEvidence
    );
    assert!(!page2_under.receipt.assessment.roster_complete);
    assert!(!rules::roster(&page2_under.receipt.inputs).complete);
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

#[tokio::test]
async fn rate_limit_429_exponential_backoff_without_retry_after_exhaustion_and_inter_page_pacing() {
    assert_eq!(REQUEST_SPACING, Duration::from_millis(200));

    // 1. 429 without Retry-After header retries via exponential backoff and succeeds.
    let fake = FakeDeel::start().await;
    let ok_page = Page::ok(envelope(
        vec![person(
            ANA,
            Some("active"),
            Some("2024-01-01"),
            None,
            Some("ana@northwind.example"),
        )],
        0,
        1,
        1,
    ));
    fake.clear();
    fake.set(
        0,
        vec![
            Page::status(StatusCode::TOO_MANY_REQUESTS),
            Page::status(StatusCode::TOO_MANY_REQUESTS),
            ok_page,
        ],
    );
    let recovered = collect(&fake).await;
    assert_eq!(recovered.receipt.assessment.outcome, Outcome::Passed);
    assert_eq!(fake.hits(0), 3);

    // 2. Persistent 429 exhausts BACKOFF_DOUBLINGS + 1 retries -> RateLimited.
    let fake_exhausted = FakeDeel::start().await;
    fake_exhausted.clear();
    fake_exhausted.set(0, vec![Page::status(StatusCode::TOO_MANY_REQUESTS)]);
    let limited = collect(&fake_exhausted).await;
    assert_eq!(
        limited.receipt.inputs.people_error,
        Some(SourceError::RateLimited)
    );
    assert_eq!(limited.health.state, HealthState::Degraded);
    assert_eq!(
        limited.receipt.assessment.coverage_reasons,
        vec![CoverageReason::RateLimit]
    );
    assert_eq!(
        fake_exhausted.hits(0),
        usize::try_from(BACKOFF_DOUBLINGS + 2).unwrap()
    );

    // 3. Inter-page pacing enforces configured request spacing between consecutive pages.
    let fake_paced = FakeDeel::start().await;
    let (_dir, file) = token_file();
    let paced = Config::fixture_with_request_spacing(
        WORKSPACE,
        fake_paced.origin.clone(),
        file,
        Duration::from_millis(15),
    );
    let paced_run = observe(&paced, super::deadline()).await;
    assert_eq!(paced_run.receipt.assessment.outcome, Outcome::Passed);
    let times = fake_paced.request_times();
    assert_eq!(times.len(), 2);
    assert!(
        times[1].saturating_duration_since(times[0]) >= Duration::from_millis(10),
        "expected >= 10ms inter-page spacing, got {:?}",
        times[1].saturating_duration_since(times[0])
    );
}

#[tokio::test]
async fn missing_id_malformed_date_and_top_level_end_date_priority() {
    let fake = FakeDeel::start().await;

    // Missing or empty person id -> InvalidResponse.
    for bad_row in [
        json!({ "hiring_status": "active", "start_date": "2024-01-01", "emails": [] }),
        json!({ "id": "   ", "hiring_status": "active", "start_date": "2024-01-01", "emails": [] }),
    ] {
        fake.clear();
        fake.set(0, vec![Page::ok(envelope(vec![bad_row], 0, 1, 1))]);
        let run = collect(&fake).await;
        assert_eq!(
            run.receipt.inputs.people_error,
            Some(SourceError::InvalidResponse)
        );
    }

    // Malformed date string -> InvalidResponse.
    fake.clear();
    fake.set(
        0,
        vec![Page::ok(envelope(
            vec![person(
                ANA,
                Some("active"),
                Some("2024-01-01Tnot-a-time"),
                None,
                Some("ana@northwind.example"),
            )],
            0,
            1,
            1,
        ))],
    );
    let bad_date = collect(&fake).await;
    assert_eq!(
        bad_date.receipt.inputs.people_error,
        Some(SourceError::InvalidResponse)
    );

    // Top-level end date priority order:
    // direct_employee_termination_last_day > worker_termination_last_date_of_work >
    // last_day_of_work_local_date > termination_last_day > completion_date.
    fake.clear();
    fake.set(
        0,
        vec![Page::ok(envelope(
            vec![
                json!({
                    "id": "p1",
                    "hiring_status": "terminated",
                    "start_date": "2023-01-01",
                    "direct_employee_termination_last_day": "2026-01-10",
                    "worker_termination_last_date_of_work": "2026-01-11",
                    "last_day_of_work_local_date": "2026-01-12",
                    "termination_last_day": "2026-01-13",
                    "completion_date": "2026-01-14",
                    "emails": [{ "type": "work", "value": "p1@northwind.example" }]
                }),
                json!({
                    "id": "p2",
                    "hiring_status": "terminated",
                    "start_date": "2023-01-01",
                    "worker_termination_last_date_of_work": "2026-02-11T00:00:00Z",
                    "last_day_of_work_local_date": "2026-02-12",
                    "termination_last_day": "2026-02-13",
                    "completion_date": "2026-02-14",
                    "emails": [{ "type": "work", "value": "p2@northwind.example" }]
                }),
                json!({
                    "id": "p3",
                    "hiring_status": "inactive",
                    "start_date": "2023-01-01",
                    "last_day_of_work_local_date": "2026-03-12",
                    "termination_last_day": "2026-03-13",
                    "completion_date": "2026-03-14",
                    "emails": [{ "type": "work", "value": "p3@northwind.example" }]
                }),
                json!({
                    "id": "p4",
                    "hiring_status": "inactive",
                    "start_date": "2023-01-01",
                    "termination_last_day": "2026-04-13",
                    "completion_date": "2026-04-14",
                    "emails": [{ "type": "work", "value": "p4@northwind.example" }]
                }),
                json!({
                    "id": "p5",
                    "hiring_status": "inactive",
                    "start_date": "2023-01-01",
                    "completion_date": "2026-05-14",
                    "emails": [{ "type": "work", "value": "p5@northwind.example" }]
                }),
            ],
            0,
            5,
            5,
        ))],
    );
    let prio = collect(&fake).await;
    assert_eq!(prio.receipt.assessment.outcome, Outcome::Passed);
    let roster = rules::roster(&prio.receipt.inputs);
    for (id, expected) in [
        ("p1", "2026-01-10"),
        ("p2", "2026-02-11"),
        ("p3", "2026-03-12"),
        ("p4", "2026-04-13"),
        ("p5", "2026-05-14"),
    ] {
        let p = roster.people.iter().find(|p| p.id == id).unwrap();
        assert_eq!(
            p.end_date,
            Some(NaiveDate::parse_from_str(expected, "%Y-%m-%d").unwrap()),
            "person {id}"
        );
    }
}

#[test]
fn offline_replay_via_receipt_and_portable_verify_and_64_kib_export_trimming() {
    let now = Utc::now();
    let mut people = Vec::new();
    // 1 active person missing work_email + 550 complete people to force 64 KiB trimming.
    people.push(DeelPerson {
        id: "deel-missing-0".to_owned(),
        hiring_status: Some("active".to_owned()),
        person_status: None,
        start_date: NaiveDate::from_ymd_opt(2025, 1, 1),
        end_date: None,
        work_email: None,
        manager_id: None,
        department: Some("Engineering".to_owned()),
        job_title: Some("Engineer".to_owned()),
    });
    for i in 1..=550 {
        people.push(DeelPerson {
            id: format!("deel-p-{i:04}"),
            hiring_status: Some("active".to_owned()),
            person_status: None,
            start_date: NaiveDate::from_ymd_opt(2024, 6, 1),
            end_date: None,
            work_email: Some(format!("person-{i:04}@northwind-long-domain-name.example")),
            manager_id: Some("deel-p-0001".to_owned()),
            department: Some("Engineering".to_owned()),
            job_title: Some("Senior Software Engineer".to_owned()),
        });
    }

    let inputs = Inputs {
        observed_at: now,
        people,
        people_error: None,
        missing_scopes: Vec::new(),
        redacted_fields: Vec::new(),
    };
    let receipt = Receipt::new(inputs);
    assert_eq!(receipt.assessment.outcome, Outcome::Failed);
    assert_eq!(receipt.assessment.total_people, 551);
    assert_eq!(receipt.assessment.people_with_missing_fields, 1);

    // 1. Receipt JSON round-trip replays identically (outcome + roster facts).
    let raw_receipt = serde_json::to_string(&receipt).unwrap();
    let restored: Receipt = serde_json::from_str(&raw_receipt).unwrap();
    assert_eq!(restored.replay(), Some(Outcome::Failed));
    assert_eq!(
        rules::roster(&restored.inputs),
        rules::roster(&receipt.inputs)
    );
    assert!(rules::roster(&restored.inputs).complete);
    assert_eq!(rules::roster(&restored.inputs).people.len(), 551);

    // Unknown rule version returns None.
    let mut future = restored.clone();
    future.rule_version = "deel.roster-complete@99".to_owned();
    assert_eq!(future.replay(), None);

    // 2. Portable export trims observations under 64 KiB, puts missing-field person first,
    //    includes `people-not-listed`, and replays via `portable::verify(..., [RULE])`.
    let check = rules::result(WORKSPACE, &restored.inputs, &restored.assessment, now);
    assert!(portable::fits(WORKSPACE, &check));
    let bundle = portable::export(WORKSPACE, &check).unwrap();
    let exported = serde_json::to_vec(&bundle).unwrap();
    assert!(exported.len() <= portable::MAX_BYTES);
    let exported_text = std::str::from_utf8(&exported).unwrap();
    assert!(exported_text.contains("deel-missing-0"));
    assert!(exported_text.contains("people-not-listed"));
    let digest = open_compliance_google_workspace::portable::digest(&exported);
    let verified = portable::verify(&exported[..], &digest, [RULE]).unwrap();
    assert_eq!(verified.outcome.as_str(), "failed");
}

#[tokio::test]
async fn active_and_onboarding_fixed_term_completion_date_and_not_started_rehire_stay_out_of_leavers()
 {
    let fake = FakeDeel::start().await;
    fake.clear();
    fake.set(
        0,
        vec![Page::ok(envelope(
            vec![
                // Active fixed-term contractor with scheduled completion_date and is_ended: false.
                json!({
                    "id": ANA,
                    "hiring_status": "active",
                    "start_date": "2026-01-15",
                    "completion_date": "2026-06-30T00:00:00.000Z",
                    "emails": [{ "type": "work", "value": "ana@northwind.example" }],
                    "employments": [
                        {
                            "is_ended": false,
                            "start_date": "2026-01-15",
                            "completion_date": "2026-06-30T00:00:00.000Z"
                        }
                    ]
                }),
                // Onboarding (NotStarted) fixed-term contractor carrying completion_date.
                json!({
                    "id": BEN,
                    "hiring_status": "onboarding",
                    "start_date": "2026-03-20",
                    "completion_date": "2026-06-20T00:00:00.000Z",
                    "emails": []
                }),
                // Rehired NotStarted (onboarding) worker with stale termination_last_day < start_date.
                json!({
                    "id": CLEO,
                    "hiring_status": "onboarding",
                    "start_date": "2026-04-01",
                    "termination_last_day": "2025-05-01",
                    "emails": []
                }),
            ],
            0,
            3,
            3,
        ))],
    );

    let collected = collect(&fake).await;
    assert_eq!(collected.receipt.assessment.outcome, Outcome::Passed);
    let roster = rules::roster(&collected.receipt.inputs);
    assert!(roster.complete);

    let ana = roster.people.iter().find(|p| p.id == ANA).unwrap();
    assert_eq!(ana.status, Status::Active);
    assert_eq!(ana.end_date, None);

    let ben = roster.people.iter().find(|p| p.id == BEN).unwrap();
    assert_eq!(ben.status, Status::NotStarted);
    assert_eq!(ben.end_date, None);

    let cleo = roster.people.iter().find(|p| p.id == CLEO).unwrap();
    assert_eq!(cleo.status, Status::NotStarted);
    assert_eq!(cleo.end_date, None);

    let window = roster
        .joiners_and_leavers(
            NaiveDate::from_ymd_opt(2025, 1, 1).unwrap(),
            NaiveDate::from_ymd_opt(2026, 12, 31).unwrap(),
        )
        .unwrap();
    assert!(
        window.leavers.is_empty(),
        "expected no leavers, got {:?}",
        window.leavers
    );
}

#[tokio::test]
async fn employments_is_ended_flag_is_authoritative_and_validates_type() {
    let fake = FakeDeel::start().await;
    fake.clear();
    fake.set(
        0,
        vec![Page::ok(envelope(
            vec![
                // Rehired active worker whose historical employment has unrecognized
                // contract_status ("archived") but explicit is_ended: true.
                json!({
                    "id": ANA,
                    "hiring_status": "active",
                    "emails": [],
                    "employments": [
                        {
                            "is_ended": true,
                            "contract_status": "archived",
                            "start_date": "2021-01-10",
                            "work_email": "old@northwind.example",
                            "job_title": "Junior"
                        },
                        {
                            "is_ended": false,
                            "hiring_status": "active",
                            "contract_status": "in_progress",
                            "start_date": "2025-09-01",
                            "work_email": "new@northwind.example",
                            "job_title": "Principal"
                        }
                    ]
                }),
                // Active fixed-term contractor with no nested status strings and explicit
                // is_ended: false alongside completion_date.
                json!({
                    "id": BEN,
                    "hiring_status": "active",
                    "emails": [{ "type": "work", "value": "ben@northwind.example" }],
                    "employments": [
                        {
                            "is_ended": false,
                            "start_date": "2026-01-15",
                            "completion_date": "2026-06-30"
                        }
                    ]
                }),
            ],
            0,
            2,
            2,
        ))],
    );

    let collected = collect(&fake).await;
    assert_eq!(collected.receipt.assessment.outcome, Outcome::Passed);
    let roster = rules::roster(&collected.receipt.inputs);
    assert!(roster.complete);

    let ana = roster.people.iter().find(|p| p.id == ANA).unwrap();
    assert_eq!(ana.status, Status::Active);
    assert_eq!(ana.start_date, NaiveDate::from_ymd_opt(2025, 9, 1));
    assert_eq!(ana.work_email.as_deref(), Some("new@northwind.example"));
    assert_eq!(ana.title.as_deref(), Some("Principal"));
    assert_eq!(ana.end_date, None);

    let ben = roster.people.iter().find(|p| p.id == BEN).unwrap();
    assert_eq!(ben.status, Status::Active);
    assert_eq!(ben.start_date, NaiveDate::from_ymd_opt(2026, 1, 15));
    assert_eq!(ben.end_date, None);

    // Non-boolean employments[].is_ended fails closed with InvalidResponse.
    fake.clear();
    fake.set(
        0,
        vec![Page::ok(envelope(
            vec![json!({
                "id": ANA,
                "hiring_status": "active",
                "start_date": "2025-01-01",
                "emails": [{ "type": "work", "value": "ana@northwind.example" }],
                "employments": [{ "is_ended": "yes", "start_date": "2025-01-01" }]
            })],
            0,
            1,
            1,
        ))],
    );
    let bad_flag = collect(&fake).await;
    assert_eq!(
        bad_flag.receipt.inputs.people_error,
        Some(SourceError::InvalidResponse)
    );
    assert_eq!(
        bad_flag.receipt.assessment.outcome,
        Outcome::InsufficientEvidence
    );
}

#[tokio::test]
async fn other_status_non_ended_employment_keeps_completion_date_out_of_leavers() {
    let fake = FakeDeel::start().await;
    fake.clear();
    fake.set(
        0,
        vec![Page::ok(envelope(
            vec![
                // Unrecognized status (`sabbatical`) fixed-term worker with top-level
                // completion_date and explicit employments[].is_ended: false -> never a leaver.
                json!({
                    "id": ANA,
                    "hiring_status": "sabbatical",
                    "start_date": "2025-01-15",
                    "completion_date": "2026-06-30T00:00:00.000Z",
                    "emails": [{ "type": "work", "value": "ana@northwind.example" }],
                    "employments": [
                        {
                            "is_ended": false,
                            "start_date": "2025-01-15",
                            "completion_date": "2026-06-30T00:00:00.000Z"
                        }
                    ]
                }),
                // Unrecognized status with a mix of ended and non-ended employments plus stale
                // top-level termination/completion dates -> non-ended employment still wins.
                json!({
                    "id": BEN,
                    "hiring_status": "sabbatical",
                    "start_date": "2024-01-10",
                    "termination_last_day": "2025-03-01",
                    "completion_date": "2026-06-30T00:00:00.000Z",
                    "emails": [{ "type": "work", "value": "ben@northwind.example" }],
                    "employments": [
                        {
                            "is_ended": true,
                            "start_date": "2024-01-10",
                            "termination_last_day": "2025-03-01"
                        },
                        {
                            "is_ended": false,
                            "start_date": "2025-09-01",
                            "completion_date": "2026-06-30T00:00:00.000Z"
                        }
                    ]
                }),
                // Unrecognized status with empty employments and top-level completion_date ->
                // completion_date is NOT promoted without ended employments.
                json!({
                    "id": CLEO,
                    "hiring_status": "custom_empty",
                    "start_date": "2025-02-01",
                    "completion_date": "2026-05-15T00:00:00.000Z",
                    "emails": [{ "type": "work", "value": "cleo@northwind.example" }],
                    "employments": []
                }),
                // Unrecognized status where every employment has ended -> top-level
                // completion_date IS promoted into end_date.
                json!({
                    "id": DAN,
                    "hiring_status": "custom_ended",
                    "start_date": "2024-06-01",
                    "completion_date": "2026-04-30T00:00:00.000Z",
                    "emails": [{ "type": "work", "value": "dan@northwind.example" }],
                    "employments": [
                        {
                            "is_ended": true,
                            "start_date": "2024-06-01"
                        }
                    ]
                }),
            ],
            0,
            4,
            4,
        ))],
    );

    let collected = collect(&fake).await;
    assert_eq!(collected.receipt.assessment.outcome, Outcome::Failed);
    let roster = rules::roster(&collected.receipt.inputs);
    assert!(roster.complete);

    let ana = roster.people.iter().find(|p| p.id == ANA).unwrap();
    assert_eq!(ana.status, Status::Other);
    assert_eq!(ana.end_date, None);

    let ben = roster.people.iter().find(|p| p.id == BEN).unwrap();
    assert_eq!(ben.status, Status::Other);
    assert_eq!(ben.end_date, None);

    let cleo = roster.people.iter().find(|p| p.id == CLEO).unwrap();
    assert_eq!(cleo.status, Status::Other);
    assert_eq!(cleo.end_date, None);

    let dan = roster.people.iter().find(|p| p.id == DAN).unwrap();
    assert_eq!(dan.status, Status::Other);
    assert_eq!(dan.end_date, NaiveDate::from_ymd_opt(2026, 4, 30));

    let window = roster
        .joiners_and_leavers(
            NaiveDate::from_ymd_opt(2025, 1, 1).unwrap(),
            NaiveDate::from_ymd_opt(2026, 12, 31).unwrap(),
        )
        .unwrap();
    let leaver_ids: Vec<&str> = window.leavers.iter().map(|p| p.id.as_str()).collect();
    assert_eq!(leaver_ids, [DAN]);
}
