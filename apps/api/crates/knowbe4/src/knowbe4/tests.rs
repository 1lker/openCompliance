//! Unit and synthetic HTTP tests for the KnowBe4 Reporting API connector (`IAN-556`).
//! No test calls a live KnowBe4 server.

use std::{
    collections::BTreeMap,
    io::Write,
    sync::{Arc, Mutex},
    time::Duration,
};

use axum::http::StatusCode;
use chrono::{Duration as ChronoDuration, NaiveDate, TimeZone, Utc};
use open_compliance_google_workspace::{BACKOFF_DOUBLINGS, portable::digest};
use serde_json::json;

use super::{
    Config, Failure,
    client::{ApiKey, KnowBe4, PAGE_LIMIT, parse_region_origin, retry_after},
    observe,
    routes::resolve_scope_grants,
    rules::{
        self, Account, EXCLUDED_EMAILS, EXCLUDED_EMAILS_PARAMETER, Endpoint, Inputs, JudgedInputs,
        KnowBe4User, ONBOARDING_GRACE_DAYS, ONBOARDING_GRACE_DAYS_PARAMETER, Outcome,
        PARAMETER_INPUTS, PARAMETERS, Receipt, RecordedRoster, SourceError, Standing,
        TRAINING_WINDOW_DAYS, TRAINING_WINDOW_DAYS_PARAMETER, TrainingCampaign, TrainingEnrollment,
        assess, valid_work_email,
    },
    test_support::{
        ACCOUNT_PATH, ALICE, BOB, CAMPAIGNS_FIRST_PAGE, CLARA, DEV, ELENA, ENROLLMENTS_FIRST_PAGE,
        FRANK_LEAVER, FakeKnowBe4, Page, USERS_FIRST_PAGE, account_json, campaign_json,
        complete_roster, enrollment_json, hr_person, incomplete_roster, northwind_roster,
        secret_file, secret_file_with, settings_with, unset_settings, user_json,
    },
};
use crate::{
    access::AccessPolicy,
    connector_contract::{
        CoverageReason, CoverageState, Outcome as ContractOutcome, Provider, RuleIdentity,
        health::HealthState, portable,
    },
    hr_roster::{self, Recorded, Roster, Status as HrStatus},
    test_settings::{Settings, Value as SettingValue},
};

const WORKSPACE: &str = "northwind";
const FAST_BACKOFF: Duration = Duration::from_millis(1);

async fn run_fixture(
    fake: &FakeKnowBe4,
    roster: Option<Recorded>,
    settings: &Settings,
) -> super::Collected {
    let (_dir, file) = secret_file();
    let config = Config::fixture_with_backoff(WORKSPACE, fake.origin.clone(), file, FAST_BACKOFF);
    observe(&config, roster, settings, super::deadline()).await
}

fn standings_by_id(receipt: &Receipt) -> BTreeMap<String, Standing> {
    receipt
        .assessment
        .people
        .iter()
        .map(|person| (person.roster_person_id.clone(), person.standing))
        .collect()
}

fn verify_portable(
    config: &Config,
    collected: &super::Collected,
) -> (portable::Bundle, portable::Verification) {
    let check = rules::result(
        WORKSPACE,
        config.base_url(),
        &config.target_name(),
        &collected.receipt.inputs,
        &collected.receipt.assessment,
        &collected.settings,
        collected.started_at,
    );
    assert!(portable::fits(WORKSPACE, &check));
    let bundle = portable::export(WORKSPACE, &check).unwrap();
    let bytes = serde_json::to_vec(&bundle).unwrap();
    let expected = digest(&bytes);
    let verified =
        portable::verify_judged(bytes.as_slice(), &expected, [rules::RULE], &[rules::JUDGE])
            .unwrap();
    assert_eq!(verified.outcome, check.outcome());
    (bundle, verified)
}

fn exported_for(rule: RuleIdentity, document: serde_json::Value) -> portable::Bundle {
    let mut canonical = document.clone();
    canonical.sort_all_objects();
    let expected = digest(&serde_json::to_vec(&canonical).unwrap());
    let hex = expected.strip_prefix("sha256:").unwrap();
    portable::Bundle {
        format: portable::FORMAT.to_owned(),
        workspace_id: WORKSPACE.to_owned(),
        check_id: format!("{}-{hex}", rule.check_prefix),
        record: document,
    }
}

fn env_reader(values: &[(&str, &str)]) -> impl Fn(&str) -> Option<String> {
    let values: Vec<(String, String)> = values
        .iter()
        .map(|(key, value)| ((*key).to_owned(), (*value).to_owned()))
        .collect();
    move |key| {
        values
            .iter()
            .find(|(name, _)| name == key)
            .map(|(_, value)| value.clone())
    }
}

#[test]
fn config_accepts_all_five_regional_origins_and_refuses_unsafe_or_incomplete_settings() {
    let policy = AccessPolicy::new("https://app.northwind.example", false, false).unwrap();
    let demo = AccessPolicy::new("http://127.0.0.1:3000", true, true).unwrap();

    // Unset -> None.
    assert!(
        Config::from_settings(&policy, true, env_reader(&[]))
            .unwrap()
            .is_none()
    );

    // All five official regional HTTPS origins accepted.
    for (url, label) in [
        ("https://us.api.knowbe4.com", "us"),
        ("https://eu.api.knowbe4.com/", "eu"),
        ("https://ca.api.knowbe4.com", "ca"),
        ("https://uk.api.knowbe4.com", "uk"),
        ("https://de.api.knowbe4.com", "de"),
    ] {
        let config = Config::from_settings(
            &policy,
            true,
            env_reader(&[
                ("OPEN_COMPLIANCE_KNOWBE4_WORKSPACE", "northwind"),
                ("OPEN_COMPLIANCE_KNOWBE4_BASE_URL", url),
                ("OPEN_COMPLIANCE_KNOWBE4_API_KEY_FILE", "/run/secrets/kb4"),
            ]),
        )
        .unwrap()
        .unwrap();
        assert_eq!(config.region_label(), label);
        assert_eq!(config.base_url(), url.trim_end_matches('/'));
        assert_eq!(config.target_name(), format!("KnowBe4 ({label})"));
        let debug = format!("{config:?}");
        assert!(!debug.contains("/run/secrets/kb4"));
    }

    // Rejects public demo and missing shared OIDC.
    let valid_env = env_reader(&[
        ("OPEN_COMPLIANCE_KNOWBE4_WORKSPACE", "northwind"),
        (
            "OPEN_COMPLIANCE_KNOWBE4_BASE_URL",
            "https://us.api.knowbe4.com",
        ),
        ("OPEN_COMPLIANCE_KNOWBE4_API_KEY_FILE", "/run/secrets/kb4"),
    ]);
    assert!(Config::from_settings(&demo, true, &valid_env).is_err());
    assert!(Config::from_settings(&policy, false, &valid_env).is_err());

    // Rejects demo workspace, non-official host, HTTP, path, query, fragment, port, userinfo.
    for bad_url in [
        "http://us.api.knowbe4.com",
        "https://us.api.knowbe4.com/v1",
        "https://us.api.knowbe4.com?foo=bar",
        "https://us.api.knowbe4.com#frag",
        "https://us.api.knowbe4.com:443",
        "https://user:pass@us.api.knowbe4.com",
        "https://evil.api.knowbe4.com",
        "https://training.knowbe4.com",
    ] {
        assert!(parse_region_origin(bad_url).is_none(), "{bad_url}");
    }

    assert!(
        Config::from_settings(
            &policy,
            true,
            env_reader(&[
                ("OPEN_COMPLIANCE_KNOWBE4_WORKSPACE", "demo"),
                (
                    "OPEN_COMPLIANCE_KNOWBE4_BASE_URL",
                    "https://us.api.knowbe4.com",
                ),
                ("OPEN_COMPLIANCE_KNOWBE4_API_KEY_FILE", "/run/secrets/kb4"),
            ]),
        )
        .is_err()
    );

    // ApiKey rejects empty, whitespace, internal spaces, control chars, and redacts Debug.
    assert!(ApiKey::new("").is_none());
    assert!(ApiKey::new("   \n\t").is_none());
    assert!(ApiKey::new("bad token").is_none());
    assert!(ApiKey::new("bad\ntoken").is_none());
    assert!(ApiKey::new("bad\x07token").is_none());
    let key = ApiKey::new("  valid-token-xyz\r\n").unwrap();
    assert_eq!(format!("{key:?}"), "ApiKey(..)");
    assert!(!format!("{key:?}").contains("valid-token-xyz"));
}

#[test]
fn work_email_and_parameter_input_validators_match_spec() {
    assert!(valid_work_email("alice@northwind.example"));
    assert!(valid_work_email(
        "  Alice.Smith+sec@sub.northwind.example  "
    ));
    assert!(!valid_work_email("not-an-email"));
    assert!(!valid_work_email("@northwind.example"));
    assert!(!valid_work_email("alice@localhost"));
    assert!(!valid_work_email("alice@.example.com"));
    assert!(!valid_work_email("alice@example.com."));
    assert!(!valid_work_email("alice@example..com"));
    assert!(!valid_work_email("a b@example.com"));
    assert!(!valid_work_email("a@b@example.com"));

    assert!(!TRAINING_WINDOW_DAYS.accepts(&SettingValue::Days { days: 0 }));
    assert!(TRAINING_WINDOW_DAYS.accepts(&SettingValue::Days { days: 1 }));
    assert!(TRAINING_WINDOW_DAYS.accepts(&SettingValue::Days { days: 365 }));
    assert!(ONBOARDING_GRACE_DAYS.accepts(&SettingValue::Days { days: 0 }));
    assert!(ONBOARDING_GRACE_DAYS.accepts(&SettingValue::Days { days: 30 }));
    assert_eq!(PARAMETERS.rule_id, rules::RULE_ID);
    assert_eq!(PARAMETERS.parameters.len(), 3);
    assert_eq!(PARAMETER_INPUTS.len(), 1);
    assert_eq!(PARAMETER_INPUTS[0].key, TRAINING_WINDOW_DAYS.key);
    assert_eq!(PARAMETER_INPUTS[0].input.bounds.unwrap().min, 1);
}

#[tokio::test]
async fn all_completed_and_within_grace_passes_and_uses_read_only_cursor_queries() {
    let now = Utc::now();
    let fake = FakeKnowBe4::start().await;
    fake.serve_all_completed(now);
    let roster = northwind_roster(now);
    let settings = settings_with(Some(365), Some(30), Some(vec!["elena@northwind.example"]));

    let (_dir, file) = secret_file();
    let config = Config::fixture_with_backoff(WORKSPACE, fake.origin.clone(), file, FAST_BACKOFF);
    let collected = observe(&config, Some(roster), &settings, super::deadline()).await;
    let receipt = &collected.receipt;

    assert_eq!(collected.failure, None);
    assert_eq!(collected.health.state, HealthState::Verified);
    assert_eq!(collected.health.reason, None);
    assert_eq!(receipt.assessment.outcome, Outcome::Passed);
    assert_eq!(receipt.assessment.coverage, CoverageState::Complete);
    assert!(receipt.assessment.coverage_reasons.is_empty());
    assert!(receipt.assessment.missing_parameters.is_empty());
    assert_eq!(receipt.assessment.in_scope, 4);
    assert_eq!(receipt.assessment.completed, 3);
    assert_eq!(receipt.assessment.within_onboarding_grace, 1);
    assert_eq!(receipt.assessment.overdue, 0);
    assert_eq!(receipt.assessment.incomplete, 0);
    assert_eq!(receipt.assessment.not_enrolled, 0);
    assert_eq!(receipt.assessment.undecided, 0);
    assert_eq!(receipt.assessment.excluded, 1);
    assert!(receipt.assessment.unmatched_knowbe4_users.is_empty());

    let map = standings_by_id(receipt);
    assert_eq!(map[ALICE], Standing::Completed);
    assert_eq!(map[BOB], Standing::Completed);
    assert_eq!(map[CLARA], Standing::WithinOnboardingGrace);
    assert_eq!(map[DEV], Standing::Completed);
    assert_eq!(map[ELENA], Standing::Excluded);

    // Every request was GET-only and never used deprecated page=.
    assert!(fake.methods().iter().all(|method| method == "GET"));
    assert!(
        fake.uris()
            .iter()
            .all(|uri| !uri.contains("?page=") && !uri.contains("&page="))
    );
    assert_eq!(fake.hits(ACCOUNT_PATH), 1);
    assert_eq!(fake.hits(USERS_FIRST_PAGE), 1);
    assert_eq!(fake.hits(CAMPAIGNS_FIRST_PAGE), 1);
    assert_eq!(fake.hits(ENROLLMENTS_FIRST_PAGE), 1);

    assert_eq!(receipt.replay_recorded(), Some(Outcome::Passed));
    verify_portable(&config, &collected);
}

#[tokio::test]
async fn overdue_not_enrolled_cancelled_campaign_and_unmatched_sides() {
    let now = Utc::now();
    let fake = FakeKnowBe4::start().await;
    fake.serve_northwind(now);
    let roster = northwind_roster(now);
    let settings = settings_with(Some(365), Some(30), Some(vec!["elena@northwind.example"]));

    let (_dir, file) = secret_file();
    let config = Config::fixture_with_backoff(WORKSPACE, fake.origin.clone(), file, FAST_BACKOFF);
    let collected = observe(&config, Some(roster), &settings, super::deadline()).await;
    let assessment = &collected.receipt.assessment;

    assert_eq!(assessment.outcome, Outcome::Failed);
    assert_eq!(assessment.coverage, CoverageState::Complete);
    assert_eq!(assessment.campaigns_observed, 2);
    assert_eq!(assessment.cancelled_campaigns_ignored, 1);
    assert_eq!(assessment.in_scope, 4);
    assert_eq!(assessment.completed, 1); // Alice (cancelled Past Due ignored!)
    assert_eq!(assessment.within_onboarding_grace, 1); // Clara
    assert_eq!(assessment.overdue, 1); // Bob
    assert_eq!(assessment.not_enrolled, 1); // Dev
    assert_eq!(assessment.excluded, 1); // Elena

    let map = standings_by_id(&collected.receipt);
    assert_eq!(map[ALICE], Standing::Completed);
    assert_eq!(map[BOB], Standing::Overdue);
    assert_eq!(map[CLARA], Standing::WithinOnboardingGrace);
    assert_eq!(map[DEV], Standing::NotEnrolled);
    assert_eq!(map[ELENA], Standing::Excluded);

    // Dev matched neither active KnowBe4 user nor enrollment.
    assert_eq!(assessment.unmatched_roster_people.len(), 1);
    assert_eq!(assessment.unmatched_roster_people[0].roster_person_id, DEV);
    assert_eq!(
        assessment.unmatched_roster_people[0].standing,
        Standing::NotEnrolled
    );

    // Frank is an active KnowBe4 user whose HR roster status is Leaver.
    assert_eq!(assessment.unmatched_knowbe4_users.len(), 1);
    assert_eq!(assessment.unmatched_knowbe4_users[0].user_id, 106);
    assert_eq!(
        assessment.unmatched_knowbe4_users[0].hr_roster_status,
        Some(HrStatus::Leaver)
    );

    let check = rules::result(
        WORKSPACE,
        config.base_url(),
        &config.target_name(),
        &collected.receipt.inputs,
        assessment,
        &collected.settings,
        collected.started_at,
    );
    let alice_obs = check
        .observations()
        .iter()
        .find(|obs| obs.key == format!("person-{ALICE}"))
        .expect("alice observation");
    let expected_enrolment =
        "enrolment 1 (enrolled 5 Jan 2026, 09:00 UTC, started 6 Jan 2026, 09:00 UTC)";
    assert!(
        alice_obs.detail.contains(expected_enrolment),
        "{}",
        alice_obs.detail
    );
    let dev_obs = check
        .observations()
        .iter()
        .find(|obs| obs.key == format!("person-{DEV}"))
        .expect("dev observation");
    assert!(
        dev_obs.detail.contains("enrolment none"),
        "{}",
        dev_obs.detail
    );
    let unmatched_summary = check
        .observations()
        .iter()
        .find(|obs| obs.key == "unmatched-knowbe4-users")
        .expect("unmatched KnowBe4 users summary fact");
    assert!(
        unmatched_summary.detail.contains("1 active KnowBe4 user"),
        "{}",
        unmatched_summary.detail
    );
    let frank_obs = check
        .observations()
        .iter()
        .find(|obs| obs.key == "unmatched-knowbe4-user-106")
        .expect("unmatched KnowBe4 user observation for Frank");
    assert!(frank_obs.label.contains("frank@northwind.example"));
    assert!(
        frank_obs.detail.contains("HR roster status: leaver"),
        "{}",
        frank_obs.detail
    );

    verify_portable(&config, &collected);
}

#[tokio::test]
async fn pagination_supports_headers_link_and_envelopes_and_fails_closed_on_gaps() {
    let now = Utc::now();
    let recent = now - ChronoDuration::days(10);
    let roster = complete_roster(
        Provider::Rippling,
        now,
        vec![
            hr_person(
                ALICE,
                HrStatus::Active,
                Some("alice@northwind.example"),
                Some(now.date_naive() - ChronoDuration::days(100)),
                None,
            ),
            hr_person(
                BOB,
                HrStatus::Active,
                Some("bob@northwind.example"),
                Some(now.date_naive() - ChronoDuration::days(100)),
                None,
            ),
        ],
    );
    let settings = settings_with(Some(365), Some(30), Some(vec![]));

    // 1. Multi-page using x-next-cursor (users), same-origin Link rel="next" (campaigns),
    //    and JSON envelope { data, pagination.next_cursor } (enrollments).
    let fake = FakeKnowBe4::start().await;
    fake.set(
        ACCOUNT_PATH,
        vec![Page::ok(account_json("Northwind", "Diamond", 20))],
    );
    fake.set(
        USERS_FIRST_PAGE,
        vec![
            Page::ok(json!([user_json(
                1,
                Some("alice@northwind.example"),
                Some("active"),
                &[]
            )]))
            .header("x-next-cursor", "u-page-2"),
        ],
    );
    fake.set(
        "/v1/users?cursor=u-page-2&per_page=500",
        vec![Page::ok(json!([user_json(
            2,
            Some("bob@northwind.example"),
            Some("active"),
            &[]
        )]))],
    );
    fake.set(
        CAMPAIGNS_FIRST_PAGE,
        vec![
            Page::ok(json!([campaign_json(10, "C1", "In Progress")])).header(
                "link",
                &format!(
                    "<{}/v1/training/campaigns?exclude_percentages=true&cursor=0&per_page=500>; rel=\"first\", <{}/v1/training/campaigns?exclude_percentages=true&cursor=c-page-2&per_page=500>; rel=\"next\"",
                    fake.origin.as_str().trim_end_matches('/'),
                    fake.origin.as_str().trim_end_matches('/'),
                ),
            ),
        ],
    );
    fake.set(
        "/v1/training/campaigns?exclude_percentages=true&cursor=c-page-2&per_page=500",
        vec![Page::ok(json!([campaign_json(11, "C2", "Completed")]))],
    );
    fake.set(
        ENROLLMENTS_FIRST_PAGE,
        vec![Page::ok(json!({
            "data": [enrollment_json(
                100,
                Some(10),
                None,
                "Mod 1",
                Some(1),
                Some("alice@northwind.example"),
                Some("Completed"),
                Some(recent),
            )],
            "pagination": { "next_cursor": "e-page-2" }
        }))],
    );
    fake.set(
        "/v1/training/enrollments?exclude_archived_users=true&include_campaign_id=true&include_store_purchase_id=true&include_employee_number=true&cursor=e-page-2&per_page=500",
        vec![Page::ok(json!({
            "data": [enrollment_json(
                101,
                Some(11),
                None,
                "Mod 2",
                Some(2),
                Some("bob@northwind.example"),
                Some("Passed"),
                Some(recent),
            )],
            "next_cursor": null
        }))],
    );
    let collected = run_fixture(&fake, Some(roster.clone()), &settings).await;
    assert_eq!(collected.receipt.assessment.outcome, Outcome::Passed);
    assert_eq!(collected.receipt.assessment.campaigns_observed, 2);
    // Campaign name resolved from /v1/training/campaigns when omitted on enrollment.
    assert!(
        collected
            .receipt
            .assessment
            .people
            .iter()
            .any(|p| p.roster_person_id == ALICE && p.campaign_name.as_deref() == Some("C1"))
    );

    // 2. Repeated cursor ("0" or loop) -> PaginationGap.
    let loop_fake = FakeKnowBe4::start().await;
    loop_fake.set(
        ACCOUNT_PATH,
        vec![Page::ok(account_json("N", "Diamond", 10))],
    );
    loop_fake.set(
        USERS_FIRST_PAGE,
        vec![Page::ok(json!([])).header("x-next-cursor", "0")],
    );
    let collected = run_fixture(&loop_fake, Some(roster.clone()), &settings).await;
    assert_eq!(
        collected.receipt.assessment.outcome,
        Outcome::InsufficientEvidence
    );
    assert_eq!(
        collected.receipt.assessment.source_error,
        Some(SourceError::PaginationGap)
    );
    assert_eq!(
        collected.receipt.assessment.coverage_reasons,
        vec![CoverageReason::PaginationGap]
    );

    // 3. Cross-origin Link rel="next" -> PaginationGap (SSRF / token leak prevention).
    let evil_link = FakeKnowBe4::start().await;
    evil_link.set(
        ACCOUNT_PATH,
        vec![Page::ok(account_json("N", "Diamond", 10))],
    );
    evil_link.set(
        USERS_FIRST_PAGE,
        vec![
            Page::ok(json!([user_json(
                1,
                Some("alice@northwind.example"),
                Some("active"),
                &[]
            )]))
            .header(
                "link",
                "<https://evil.example/v1/users?cursor=2&per_page=500>; rel=\"next\"",
            ),
        ],
    );
    let collected = run_fixture(&evil_link, Some(roster.clone()), &settings).await;
    assert_eq!(
        collected.receipt.assessment.source_error,
        Some(SourceError::PaginationGap)
    );

    // 4. Link rel="next" without cursor query param -> PaginationGap.
    let no_cursor_link = FakeKnowBe4::start().await;
    no_cursor_link.set(
        ACCOUNT_PATH,
        vec![Page::ok(account_json("N", "Diamond", 10))],
    );
    no_cursor_link.set(
        USERS_FIRST_PAGE,
        vec![Page::ok(json!([])).header(
            "link",
            &format!(
                "<{}/v1/users?per_page=500>; rel=\"next\"",
                no_cursor_link.origin.as_str().trim_end_matches('/'),
            ),
        )],
    );
    let collected = run_fixture(&no_cursor_link, Some(roster.clone()), &settings).await;
    assert_eq!(
        collected.receipt.assessment.source_error,
        Some(SourceError::PaginationGap)
    );

    // 5. Full page (500 items) with NO next cursor -> fail closed PaginationGap!
    let full_page = FakeKnowBe4::start().await;
    full_page.set(
        ACCOUNT_PATH,
        vec![Page::ok(account_json("N", "Diamond", 500))],
    );
    let five_hundred: Vec<serde_json::Value> = (1..=PAGE_LIMIT as i64)
        .map(|id| {
            user_json(
                id,
                Some(&format!("u{id}@northwind.example")),
                Some("active"),
                &[],
            )
        })
        .collect();
    full_page.set(USERS_FIRST_PAGE, vec![Page::ok(json!(five_hundred))]);
    let collected = run_fixture(&full_page, Some(roster.clone()), &settings).await;
    assert_eq!(
        collected.receipt.assessment.source_error,
        Some(SourceError::PaginationGap)
    );
    assert_eq!(
        collected.receipt.assessment.coverage,
        CoverageState::Partial
    );

    // 6. Full page (500 items) WITH next cursor -> page 2 returns 0 items -> complete!
    let full_then_empty = FakeKnowBe4::start().await;
    full_then_empty.set(
        ACCOUNT_PATH,
        vec![Page::ok(account_json("N", "Diamond", 500))],
    );
    full_then_empty.set(
        USERS_FIRST_PAGE,
        vec![Page::ok(json!(five_hundred)).header("x-cursor", "page2")],
    );
    full_then_empty.set(
        "/v1/users?cursor=page2&per_page=500",
        vec![Page::ok(json!([]))],
    );
    full_then_empty.set(CAMPAIGNS_FIRST_PAGE, vec![Page::ok(json!([]))]);
    full_then_empty.set(ENROLLMENTS_FIRST_PAGE, vec![Page::ok(json!([]))]);
    let collected = run_fixture(&full_then_empty, Some(roster.clone()), &settings).await;
    assert_eq!(collected.receipt.assessment.source_error, None);
    assert_eq!(collected.receipt.inputs.users.len(), PAGE_LIMIT);

    // 7. Page 2 HTTP 500 -> PaginationGap with Partial coverage.
    let page2_err = FakeKnowBe4::start().await;
    page2_err.set(
        ACCOUNT_PATH,
        vec![Page::ok(account_json("N", "Diamond", 10))],
    );
    page2_err.set(
        USERS_FIRST_PAGE,
        vec![
            Page::ok(json!([user_json(
                1,
                Some("alice@northwind.example"),
                Some("active"),
                &[]
            )]))
            .header("x-next-cursor", "p2"),
        ],
    );
    page2_err.set(
        "/v1/users?cursor=p2&per_page=500",
        vec![Page::status(StatusCode::INTERNAL_SERVER_ERROR)],
    );
    let collected = run_fixture(&page2_err, Some(roster), &settings).await;
    assert_eq!(
        collected.receipt.assessment.source_error,
        Some(SourceError::PaginationGap)
    );
    assert_eq!(
        collected.receipt.assessment.coverage,
        CoverageState::Partial
    );
    assert_eq!(collected.health.state, HealthState::Degraded);
}

#[tokio::test]
async fn http_error_classification_retries_and_unreadable_key() {
    let now = Utc::now();
    let roster = northwind_roster(now);
    let settings = settings_with(Some(365), Some(30), Some(vec![]));

    // 1. Unreadable API key file -> SecretUnreadable + Revoked (never calls KnowBe4).
    let fake = FakeKnowBe4::start().await;
    fake.serve_all_completed(now);
    let missing_path = tempfile::tempdir().unwrap().path().join("does-not-exist");
    let config =
        Config::fixture_with_backoff(WORKSPACE, fake.origin.clone(), missing_path, FAST_BACKOFF);
    let collected = observe(&config, Some(roster.clone()), &settings, super::deadline()).await;
    assert_eq!(collected.failure, Some(Failure::SecretUnreadable));
    assert_eq!(collected.health.state, HealthState::Revoked);
    assert_eq!(collected.health.reason, None);
    assert_eq!(
        collected.receipt.assessment.outcome,
        Outcome::InsufficientEvidence
    );
    assert_eq!(fake.hits(ACCOUNT_PATH), 0);

    // 2. 401 Unauthorized -> Authentication + Revoked (never MissingPermission).
    let unauth = FakeKnowBe4::start().await;
    unauth.expect_key("different-token");
    unauth.serve_all_completed(now);
    let collected = run_fixture(&unauth, Some(roster.clone()), &settings).await;
    assert_eq!(collected.failure, None);
    assert_eq!(collected.health.state, HealthState::Revoked);
    assert_eq!(collected.health.reason, None);
    assert_eq!(
        collected.receipt.assessment.source_error,
        Some(SourceError::Authentication)
    );
    assert_eq!(
        collected.receipt.assessment.coverage_reasons,
        vec![CoverageReason::SourceUnavailable]
    );
    assert_eq!(unauth.hits(USERS_FIRST_PAGE), 0);

    // 3. 403 Forbidden (plan/subscription) -> OutOfLicence.
    let licence = FakeKnowBe4::start().await;
    licence.set(
        ACCOUNT_PATH,
        vec![Page::json_status(
            StatusCode::FORBIDDEN,
            json!({ "message": "Reporting API requires a Platinum or Diamond subscription." }),
        )],
    );
    let collected = run_fixture(&licence, Some(roster.clone()), &settings).await;
    assert_eq!(
        collected.receipt.assessment.source_error,
        Some(SourceError::OutOfLicence)
    );
    assert_eq!(
        collected.receipt.assessment.coverage_reasons,
        vec![CoverageReason::OutOfLicence]
    );
    assert_eq!(collected.health.state, HealthState::Degraded);
    assert_eq!(collected.health.reason, Some(CoverageReason::OutOfLicence));

    // 4. 403 Forbidden (generic permission, including substring "explanation" not matching "plan") -> AccessDenied.
    let denied = FakeKnowBe4::start().await;
    denied.set(
        ACCOUNT_PATH,
        vec![Page::json_status(
            StatusCode::FORBIDDEN,
            json!({ "message": "Forbidden: see explanation in console access settings." }),
        )],
    );
    let collected = run_fixture(&denied, Some(roster.clone()), &settings).await;
    assert_eq!(
        collected.receipt.assessment.source_error,
        Some(SourceError::AccessDenied)
    );
    assert_eq!(
        collected.receipt.assessment.coverage_reasons,
        vec![CoverageReason::MissingPermission]
    );
    assert_eq!(
        collected.health.reason,
        Some(CoverageReason::MissingPermission)
    );

    // 5. 429 Too Many Requests recovers within BACKOFF_DOUBLINGS and fails after budget.
    let recovered = FakeKnowBe4::start().await;
    recovered.serve_all_completed(now);
    recovered.set(
        ACCOUNT_PATH,
        vec![
            Page::status(StatusCode::TOO_MANY_REQUESTS),
            Page::ok(account_json("Northwind", "Diamond", 50)),
        ],
    );
    let collected = run_fixture(
        &recovered,
        Some(roster.clone()),
        &settings_with(Some(365), Some(30), Some(vec!["elena@northwind.example"])),
    )
    .await;
    assert_eq!(collected.receipt.assessment.outcome, Outcome::Passed);
    assert_eq!(recovered.hits(ACCOUNT_PATH), 2);

    let exhausted = FakeKnowBe4::start().await;
    exhausted.set(
        ACCOUNT_PATH,
        vec![Page::status(StatusCode::TOO_MANY_REQUESTS)],
    );
    let collected = run_fixture(&exhausted, Some(roster.clone()), &settings).await;
    assert_eq!(
        collected.receipt.assessment.source_error,
        Some(SourceError::RateLimited)
    );
    assert_eq!(
        collected.receipt.assessment.coverage_reasons,
        vec![CoverageReason::RateLimit]
    );
    assert_eq!(
        exhausted.hits(ACCOUNT_PATH),
        usize::try_from(BACKOFF_DOUBLINGS).unwrap() + 2
    );

    // 6. 302 Redirect refused (Policy::none()) -> Unavailable.
    let redirect = FakeKnowBe4::start().await;
    redirect.set(
        ACCOUNT_PATH,
        vec![
            Page::status(StatusCode::FOUND).header("location", "https://evil.example/steal-token"),
        ],
    );
    let collected = run_fixture(&redirect, Some(roster.clone()), &settings).await;
    assert_eq!(
        collected.receipt.assessment.source_error,
        Some(SourceError::Unavailable)
    );

    // 7. Invalid JSON -> InvalidResponse.
    let bad_json = FakeKnowBe4::start().await;
    bad_json.set(ACCOUNT_PATH, vec![Page::raw(StatusCode::OK, "not json")]);
    let collected = run_fixture(&bad_json, Some(roster), &settings).await;
    assert_eq!(
        collected.receipt.assessment.source_error,
        Some(SourceError::InvalidResponse)
    );

    // 8. Retry-After parser handles seconds and HTTP-date.
    let fixed_now = Utc.with_ymd_and_hms(2026, 12, 8, 12, 0, 0).unwrap();
    assert_eq!(retry_after("42", fixed_now), Some(Duration::from_secs(42)));
    assert_eq!(
        retry_after("Tue, 08 Dec 2026 12:01:30 GMT", fixed_now),
        Some(Duration::from_secs(90))
    );
    assert_eq!(
        retry_after("Tue, 08 Dec 2026 11:59:00 GMT", fixed_now),
        Some(Duration::ZERO)
    );
}

#[test]
fn rule_edge_cases_anonymization_collisions_grace_and_undated_completions() {
    let observed_at = Utc.with_ymd_and_hms(2026, 12, 8, 12, 0, 0).unwrap();
    let today = observed_at.date_naive();
    let full_settings = settings_with(Some(365), Some(30), Some(vec![]));

    let base_inputs = |roster: Option<Recorded>,
                       users: Vec<KnowBe4User>,
                       campaigns: Vec<TrainingCampaign>,
                       enrollments: Vec<TrainingEnrollment>| Inputs {
        observed_at,
        roster: roster.map(RecordedRoster::from),
        hr_roster_conflicts: Vec::new(),
        account: Some(Account {
            name: Some("Northwind".to_owned()),
            account_type: Some("paid".to_owned()),
            subscription_level: Some("Diamond".to_owned()),
            number_of_seats: Some(50),
            domains: vec!["northwind.example".to_owned()],
        }),
        users,
        campaigns,
        enrollments,
        source_error: None,
        failed_endpoint: None,
        observed_any: true,
    };

    let kb4_user =
        |id: i64, email: Option<&str>, status: Option<&str>, aliases: &[&str]| KnowBe4User {
            id,
            email: email.map(str::to_owned),
            aliases: aliases.iter().map(|s| (*s).to_owned()).collect(),
            first_name: None,
            last_name: None,
            employee_number: None,
            status: status.map(str::to_owned),
            department: None,
            joined_on: None,
            employee_start_date: None,
            archived_at: None,
            last_sign_in: None,
        };

    let enrollment =
        |id: i64,
         uid: Option<i64>,
         email: Option<&str>,
         status: Option<&str>,
         completed: Option<chrono::DateTime<Utc>>| TrainingEnrollment {
            enrollment_id: id,
            campaign_id: Some(1),
            campaign_name: Some("Annual".to_owned()),
            store_purchase_id: Some(1),
            content_type: Some("Store Purchase".to_owned()),
            module_name: Some("SAT".to_owned()),
            user_id: uid,
            user_email: email.map(str::to_owned),
            user_employee_number: None,
            enrollment_date: Some(observed_at - ChronoDuration::days(10)),
            start_date: None,
            completion_date: completed,
            status: status.map(str::to_owned),
            time_spent: Some(600),
            policy_acknowledged: None,
        };

    // 1. Missing & incomplete HR rosters -> InsufficientEvidence (health stays Verified).
    let missing = assess(&base_inputs(None, vec![], vec![], vec![]), &full_settings);
    assert_eq!(missing.outcome, Outcome::InsufficientEvidence);
    assert_eq!(
        missing.coverage_reasons,
        vec![CoverageReason::SourceUnavailable]
    );
    assert_eq!(
        rules::run_health(&base_inputs(None, vec![], vec![], vec![]), None).state,
        HealthState::Verified
    );

    let incomplete = assess(
        &base_inputs(
            Some(incomplete_roster(Provider::Rippling, observed_at)),
            vec![],
            vec![],
            vec![],
        ),
        &full_settings,
    );
    assert_eq!(incomplete.outcome, Outcome::InsufficientEvidence);
    assert!(!incomplete.roster_complete);

    // 2. Empty active HR roster -> InsufficientEvidence (Complete, in_scope = 0).
    let leaver_only = complete_roster(
        Provider::Rippling,
        observed_at,
        vec![hr_person(
            FRANK_LEAVER,
            HrStatus::Leaver,
            Some("f@n.example"),
            None,
            None,
        )],
    );
    let empty_active = assess(
        &base_inputs(Some(leaver_only), vec![], vec![], vec![]),
        &full_settings,
    );
    assert_eq!(empty_active.outcome, Outcome::InsufficientEvidence);
    assert_eq!(empty_active.coverage, CoverageState::Complete);
    assert_eq!(empty_active.in_scope, 0);

    // 3. Partial anonymization: active user without email, unidentifiable enrollment, unknown user status.
    let one_person_roster = complete_roster(
        Provider::Rippling,
        observed_at,
        vec![hr_person(
            ALICE,
            HrStatus::Active,
            Some("alice@northwind.example"),
            Some(today - ChronoDuration::days(100)),
            None,
        )],
    );
    let anon_user = assess(
        &base_inputs(
            Some(one_person_roster.clone()),
            vec![kb4_user(1, None, Some("active"), &[])],
            vec![],
            vec![],
        ),
        &full_settings,
    );
    assert_eq!(anon_user.outcome, Outcome::InsufficientEvidence);
    assert!(anon_user.anonymized_console);

    let anon_enrollment = assess(
        &base_inputs(
            Some(one_person_roster.clone()),
            vec![kb4_user(
                1,
                Some("alice@northwind.example"),
                Some("active"),
                &[],
            )],
            vec![],
            vec![enrollment(
                1,
                None,
                Some("  "),
                Some("Completed"),
                Some(observed_at),
            )],
        ),
        &full_settings,
    );
    assert_eq!(anon_enrollment.outcome, Outcome::InsufficientEvidence);
    assert!(anon_enrollment.anonymized_console);

    let bad_user_status = assess(
        &base_inputs(
            Some(one_person_roster.clone()),
            vec![kb4_user(
                1,
                Some("alice@northwind.example"),
                Some("pending"),
                &[],
            )],
            vec![],
            vec![],
        ),
        &full_settings,
    );
    assert_eq!(bad_user_status.outcome, Outcome::InsufficientEvidence);
    assert!(bad_user_status.anonymized_console);

    // 4. Active + archived KnowBe4 users sharing email -> NO false Ambiguous!
    let active_and_archived = assess(
        &base_inputs(
            Some(one_person_roster.clone()),
            vec![
                kb4_user(1, Some("alice@northwind.example"), Some("archived"), &[]),
                kb4_user(2, Some("ALICE@northwind.example"), Some("active"), &[]),
            ],
            vec![],
            vec![enrollment(
                10,
                Some(2),
                Some("alice@northwind.example"),
                Some("Completed"),
                Some(observed_at - ChronoDuration::days(5)),
            )],
        ),
        &full_settings,
    );
    assert_eq!(active_and_archived.outcome, Outcome::Passed);
    assert_eq!(active_and_archived.people[0].standing, Standing::Completed);
    assert_eq!(active_and_archived.people[0].knowbe4_user_id, Some(2));

    // 5. Archived-only user -> NotEnrolled with archived_knowbe4_user_id diagnostic.
    let archived_only = assess(
        &base_inputs(
            Some(one_person_roster.clone()),
            vec![kb4_user(
                99,
                Some("alice@northwind.example"),
                Some("archived"),
                &[],
            )],
            vec![],
            vec![],
        ),
        &full_settings,
    );
    assert_eq!(archived_only.outcome, Outcome::Failed);
    assert_eq!(archived_only.people[0].standing, Standing::NotEnrolled);
    assert_eq!(
        archived_only.people[0].knowbe4_status.as_deref(),
        Some("archived")
    );
    assert_eq!(
        archived_only.unmatched_roster_people[0].archived_knowbe4_user_id,
        Some(99)
    );

    // 6. Expired dated completion + undated completion -> CompletionDateUnknown (NEVER falsely fails!).
    let expired_plus_undated = assess(
        &base_inputs(
            Some(one_person_roster.clone()),
            vec![kb4_user(
                2,
                Some("alice@northwind.example"),
                Some("active"),
                &[],
            )],
            vec![],
            vec![
                enrollment(
                    10,
                    Some(2),
                    Some("alice@northwind.example"),
                    Some("Completed"),
                    Some(observed_at - ChronoDuration::days(400)),
                ),
                enrollment(
                    11,
                    Some(2),
                    Some("alice@northwind.example"),
                    Some("Passed"),
                    None,
                ),
            ],
        ),
        &full_settings,
    );
    assert_eq!(expired_plus_undated.outcome, Outcome::InsufficientEvidence);
    assert_eq!(
        expired_plus_undated.people[0].standing,
        Standing::CompletionDateUnknown
    );

    // 7. Unknown enrollment status -> UnknownStatus (undecided).
    let unknown_enr = assess(
        &base_inputs(
            Some(one_person_roster.clone()),
            vec![kb4_user(
                2,
                Some("alice@northwind.example"),
                Some("active"),
                &[],
            )],
            vec![],
            vec![enrollment(
                10,
                Some(2),
                Some("alice@northwind.example"),
                Some("Mystery Status"),
                None,
            )],
        ),
        &full_settings,
    );
    assert_eq!(unknown_enr.outcome, Outcome::InsufficientEvidence);
    assert_eq!(unknown_enr.people[0].standing, Standing::UnknownStatus);

    // 8. Onboarding grace boundaries: grace = 0 (start == today passes, start < today fails),
    //    overflow date NaiveDate::MAX never panics or falsely fails, expired completion never gets grace.
    let grace_zero = settings_with(Some(365), Some(0), Some(vec![]));
    let started_today = complete_roster(
        Provider::Rippling,
        observed_at,
        vec![hr_person(
            ALICE,
            HrStatus::Active,
            Some("a@n.example"),
            Some(today),
            None,
        )],
    );
    assert_eq!(
        assess(
            &base_inputs(Some(started_today), vec![], vec![], vec![]),
            &grace_zero
        )
        .outcome,
        Outcome::Passed
    );
    let started_yesterday = complete_roster(
        Provider::Rippling,
        observed_at,
        vec![hr_person(
            ALICE,
            HrStatus::Active,
            Some("a@n.example"),
            Some(today - ChronoDuration::days(1)),
            None,
        )],
    );
    assert_eq!(
        assess(
            &base_inputs(Some(started_yesterday), vec![], vec![], vec![]),
            &grace_zero
        )
        .outcome,
        Outcome::Failed
    );
    let max_date_roster = complete_roster(
        Provider::Rippling,
        observed_at,
        vec![hr_person(
            ALICE,
            HrStatus::Active,
            Some("a@n.example"),
            Some(NaiveDate::MAX),
            None,
        )],
    );
    let max_grace = settings_with(Some(365), Some(u16::MAX), Some(vec![]));
    assert_eq!(
        assess(
            &base_inputs(Some(max_date_roster), vec![], vec![], vec![]),
            &max_grace
        )
        .outcome,
        Outcome::Passed
    );
    // New hire started today who already has an expired completion -> fails (grace does NOT excuse!).
    let new_hire_expired = complete_roster(
        Provider::Rippling,
        observed_at,
        vec![hr_person(
            ALICE,
            HrStatus::Active,
            Some("alice@northwind.example"),
            Some(today),
            None,
        )],
    );
    let expired_new_hire = assess(
        &base_inputs(
            Some(new_hire_expired),
            vec![kb4_user(
                2,
                Some("alice@northwind.example"),
                Some("active"),
                &[],
            )],
            vec![],
            vec![enrollment(
                10,
                Some(2),
                Some("alice@northwind.example"),
                Some("Completed"),
                Some(observed_at - ChronoDuration::days(400)),
            )],
        ),
        &full_settings,
    );
    assert_eq!(expired_new_hire.outcome, Outcome::Failed);
    assert_eq!(expired_new_hire.people[0].standing, Standing::Incomplete);

    // 9. Duplicate active KnowBe4 users sharing email -> Ambiguous -> InsufficientEvidence.
    let dup_kb4 = assess(
        &base_inputs(
            Some(one_person_roster),
            vec![
                kb4_user(1, Some("alice@northwind.example"), Some("active"), &[]),
                kb4_user(
                    2,
                    Some("alt@northwind.example"),
                    Some("active"),
                    &["alice@northwind.example"],
                ),
            ],
            vec![],
            vec![],
        ),
        &full_settings,
    );
    assert_eq!(dup_kb4.outcome, Outcome::InsufficientEvidence);
    assert_eq!(dup_kb4.people[0].standing, Standing::Ambiguous);
}

#[test]
fn unset_settings_blocking_settings_offline_replay_and_tamper_refusal() {
    let observed_at = Utc.with_ymd_and_hms(2026, 12, 8, 12, 0, 0).unwrap();
    let today = observed_at.date_naive();
    let roster = complete_roster(
        Provider::Rippling,
        observed_at,
        vec![
            hr_person(
                ALICE,
                HrStatus::Active,
                Some("alice@northwind.example"),
                Some(today - ChronoDuration::days(100)),
                None,
            ),
            hr_person(
                BOB,
                HrStatus::Active,
                Some("bob@northwind.example"),
                Some(today - ChronoDuration::days(100)),
                None,
            ),
        ],
    );
    let inputs = Inputs {
        observed_at,
        roster: Some(RecordedRoster::from(roster)),
        hr_roster_conflicts: Vec::new(),
        account: Some(Account {
            name: Some("Northwind".to_owned()),
            account_type: Some("paid".to_owned()),
            subscription_level: Some("Diamond".to_owned()),
            number_of_seats: Some(25),
            domains: vec!["northwind.example".to_owned()],
        }),
        users: vec![
            KnowBe4User {
                id: 1,
                email: Some("alice@northwind.example".to_owned()),
                aliases: vec![],
                first_name: None,
                last_name: None,
                employee_number: None,
                status: Some("active".to_owned()),
                department: None,
                joined_on: None,
                employee_start_date: None,
                archived_at: None,
                last_sign_in: None,
            },
            KnowBe4User {
                id: 2,
                email: Some("bob@northwind.example".to_owned()),
                aliases: vec![],
                first_name: None,
                last_name: None,
                employee_number: None,
                status: Some("active".to_owned()),
                department: None,
                joined_on: None,
                employee_start_date: None,
                archived_at: None,
                last_sign_in: None,
            },
        ],
        campaigns: vec![],
        enrollments: vec![
            TrainingEnrollment {
                enrollment_id: 1,
                campaign_id: None,
                campaign_name: Some("Annual".to_owned()),
                store_purchase_id: None,
                content_type: None,
                module_name: Some("M1".to_owned()),
                user_id: Some(1),
                user_email: Some("alice@northwind.example".to_owned()),
                user_employee_number: None,
                enrollment_date: Some(observed_at - ChronoDuration::days(20)),
                start_date: None,
                completion_date: Some(observed_at - ChronoDuration::days(10)),
                status: Some("Completed".to_owned()),
                time_spent: None,
                policy_acknowledged: None,
            },
            TrainingEnrollment {
                enrollment_id: 2,
                campaign_id: None,
                campaign_name: Some("Annual".to_owned()),
                store_purchase_id: None,
                content_type: None,
                module_name: Some("M1".to_owned()),
                user_id: Some(2),
                user_email: Some("bob@northwind.example".to_owned()),
                user_employee_number: None,
                enrollment_date: Some(observed_at - ChronoDuration::days(20)),
                start_date: None,
                completion_date: None,
                status: Some("Past Due".to_owned()),
                time_spent: None,
                policy_acknowledged: None,
            },
        ],
        source_error: None,
        failed_endpoint: None,
        observed_any: true,
    };

    // 1. All settings unset: Bob is Past Due and Alice needs trainingWindowDays.
    let unset = unset_settings();
    let receipt = Receipt::new(inputs.clone(), &unset);
    assert_eq!(receipt.assessment.outcome, Outcome::InsufficientEvidence);
    assert_eq!(
        receipt.assessment.coverage_reasons,
        vec![CoverageReason::SettingNotSet]
    );
    assert_eq!(
        receipt.assessment.missing_parameters,
        vec![
            EXCLUDED_EMAILS_PARAMETER.to_owned(),
            TRAINING_WINDOW_DAYS_PARAMETER.to_owned(),
        ]
    );
    let check = rules::result(
        WORKSPACE,
        "https://us.api.knowbe4.com",
        "KnowBe4 (us)",
        &receipt.inputs,
        &receipt.assessment,
        &unset,
        observed_at,
    );
    assert_eq!(
        check.blocking_settings(),
        &[EXCLUDED_EMAILS.key, TRAINING_WINDOW_DAYS.key]
    );
    let bundle = portable::export(WORKSPACE, &check).unwrap();
    let bytes = serde_json::to_vec(&bundle).unwrap();
    let verified = portable::verify_judged(
        bytes.as_slice(),
        &digest(&bytes),
        [rules::RULE],
        &[rules::JUDGE],
    )
    .unwrap();
    assert_eq!(verified.outcome, ContractOutcome::InsufficientEvidence);

    // 2. Offline Receipt::replay with excluded_emails = State::None (even while window unset) -> Failed!
    let none_excluded = settings_with(None, None, Some(vec![]));
    let replayed_fail = receipt.replay(&none_excluded);
    assert_eq!(replayed_fail.outcome, Outcome::Failed);
    assert!(replayed_fail.missing_parameters.is_empty());
    assert_eq!(replayed_fail.coverage, CoverageState::Complete);

    // 3. Offline Receipt::replay excluding Bob + window = 365 -> Passed!
    let bob_excluded = settings_with(Some(365), None, Some(vec!["bob@northwind.example"]));
    let replayed_pass = receipt.replay(&bob_excluded);
    assert_eq!(replayed_pass.outcome, Outcome::Passed);

    // 3b. Unset onboardingGraceDays: start < today waits on onboardingGraceDays; start == today passes.
    let grace_wait_roster = complete_roster(
        Provider::Rippling,
        observed_at,
        vec![hr_person(
            ALICE,
            HrStatus::Active,
            Some("alice@northwind.example"),
            Some(today - ChronoDuration::days(5)),
            None,
        )],
    );
    let grace_wait_inputs = Inputs {
        observed_at,
        roster: Some(RecordedRoster::from(grace_wait_roster)),
        hr_roster_conflicts: Vec::new(),
        account: inputs.account.clone(),
        users: vec![],
        campaigns: vec![],
        enrollments: vec![],
        source_error: None,
        failed_endpoint: None,
        observed_any: true,
    };
    let grace_unset = settings_with(Some(365), None, Some(vec![]));
    let wait_assessment = assess(&grace_wait_inputs, &grace_unset);
    assert_eq!(wait_assessment.outcome, Outcome::InsufficientEvidence);
    assert_eq!(
        wait_assessment.missing_parameters,
        vec![ONBOARDING_GRACE_DAYS_PARAMETER.to_owned()]
    );
    let wait_check = rules::result(
        WORKSPACE,
        "https://us.api.knowbe4.com",
        "KnowBe4 (us)",
        &grace_wait_inputs,
        &wait_assessment,
        &grace_unset,
        observed_at,
    );
    assert_eq!(wait_check.blocking_settings(), &[ONBOARDING_GRACE_DAYS.key]);

    // All active people excluded -> in_scope == 0 -> InsufficientEvidence (never passes!).
    let all_excluded = settings_with(
        Some(365),
        Some(30),
        Some(vec!["alice@northwind.example", "bob@northwind.example"]),
    );
    let all_excluded_assessment = receipt.replay(&all_excluded);
    assert_eq!(
        all_excluded_assessment.outcome,
        Outcome::InsufficientEvidence
    );
    assert_eq!(all_excluded_assessment.in_scope, 0);
    assert_eq!(all_excluded_assessment.excluded, 2);

    // 4. JudgedInputs consistency & overflow refusal + tamper refusal on excluded > 0.
    let overflow = JudgedInputs {
        judged: true,
        overdue: u32::MAX,
        missing_no_start: 1,
        ..JudgedInputs::default()
    };
    assert!(!overflow.consistent());

    let missing_date = JudgedInputs {
        judged: true,
        completed_only_dated_count: 1,
        oldest_dated_completion_at: None,
        ..JudgedInputs::default()
    };
    assert!(!missing_date.consistent());

    // Tamper check: excluded > 0 when excluded_emails is State::None must be rejected by JUDGE.
    let mut tampered = serde_json::to_value(&bundle.record).unwrap();
    tampered["judged"] = serde_json::to_value(JudgedInputs {
        judged: true,
        excluded: 1,
        overdue: 0,
        completed_only_dated_count: 1,
        oldest_dated_completion_at: Some(observed_at - ChronoDuration::days(1)),
        ..JudgedInputs::default()
    })
    .unwrap();
    tampered["outcome"] = json!("passed");
    tampered["coverage"] = json!({ "state": "complete", "reasons": [] });
    let tampered_bundle = exported_for(rules::RULE, tampered);
    let tampered_bytes = serde_json::to_vec(&tampered_bundle).unwrap();
    assert!(
        portable::verify_judged(
            tampered_bytes.as_slice(),
            &digest(&tampered_bytes),
            [rules::RULE],
            &[rules::JUDGE],
        )
        .is_err()
    );
}

#[test]
fn large_workforce_export_trims_within_64_kib_putting_failures_first() {
    let observed_at = Utc.with_ymd_and_hms(2026, 12, 8, 12, 0, 0).unwrap();
    let old_start = observed_at.date_naive() - ChronoDuration::days(180);
    let mut people = Vec::with_capacity(1_500);
    let mut users = Vec::with_capacity(1_700);
    let mut enrollments = Vec::with_capacity(1_500);
    for idx in 1..=1_500i64 {
        let email = format!("person-{idx:04}@northwind.example");
        people.push(hr_person(
            &format!("hr-{idx:04}"),
            HrStatus::Active,
            (idx != 1_499).then_some(email.as_str()),
            Some(old_start),
            Some("Engineering"),
        ));
        if idx == 1_499 {
            continue;
        }
        users.push(KnowBe4User {
            id: idx,
            email: Some(email.clone()),
            aliases: vec![],
            first_name: None,
            last_name: None,
            employee_number: None,
            status: Some("active".to_owned()),
            department: Some("Engineering".to_owned()),
            joined_on: None,
            employee_start_date: None,
            archived_at: None,
            last_sign_in: None,
        });
        enrollments.push(TrainingEnrollment {
            enrollment_id: idx,
            campaign_id: Some(1),
            campaign_name: Some("Annual Security Awareness".to_owned()),
            store_purchase_id: Some(1),
            content_type: Some("Store Purchase".to_owned()),
            module_name: Some("2026 Security Awareness Module".to_owned()),
            user_id: Some(idx),
            user_email: Some(email),
            user_employee_number: None,
            enrollment_date: Some(observed_at - ChronoDuration::days(30)),
            start_date: Some(observed_at - ChronoDuration::days(29)),
            completion_date: (idx != 1_500).then_some(observed_at - ChronoDuration::days(10)),
            status: Some(
                if idx == 1_500 {
                    "Past Due"
                } else {
                    "Completed"
                }
                .to_owned(),
            ),
            time_spent: Some(1200),
            policy_acknowledged: None,
        });
    }
    for extra in 1..=200i64 {
        users.push(KnowBe4User {
            id: 10_000 + extra,
            email: Some(format!("leaver-{extra:03}@northwind.example")),
            aliases: vec![],
            first_name: None,
            last_name: None,
            employee_number: None,
            status: Some("active".to_owned()),
            department: Some("Support".to_owned()),
            joined_on: None,
            employee_start_date: None,
            archived_at: None,
            last_sign_in: None,
        });
    }
    let inputs = Inputs {
        observed_at,
        roster: Some(RecordedRoster::from(complete_roster(
            Provider::Rippling,
            observed_at,
            people,
        ))),
        hr_roster_conflicts: Vec::new(),
        account: Some(Account {
            name: Some("Northwind Large".to_owned()),
            account_type: Some("paid".to_owned()),
            subscription_level: Some("Diamond".to_owned()),
            number_of_seats: Some(2000),
            domains: vec!["northwind.example".to_owned()],
        }),
        users,
        campaigns: vec![],
        enrollments,
        source_error: None,
        failed_endpoint: None,
        observed_any: true,
    };
    let settings = settings_with(Some(365), Some(30), Some(vec![]));
    let receipt = Receipt::new(inputs, &settings);
    assert_eq!(receipt.assessment.outcome, Outcome::Failed);
    let check = rules::result(
        WORKSPACE,
        "https://us.api.knowbe4.com",
        "KnowBe4 (us)",
        &receipt.inputs,
        &receipt.assessment,
        &settings,
        observed_at,
    );
    assert!(portable::fits(WORKSPACE, &check));
    let bundle = portable::export(WORKSPACE, &check).unwrap();
    let bytes = serde_json::to_vec(&bundle).unwrap();
    assert!(bytes.len() <= portable::MAX_BYTES);
    let keys: Vec<&str> = check
        .observations()
        .iter()
        .map(|obs| obs.key.as_str())
        .collect();
    assert!(keys.contains(&"unmatched-knowbe4-users"));
    assert!(keys.contains(&"people-not-listed"));
    // Failing (hr-1500) and undecided (hr-1499) HR people are kept ahead of unmatched KnowBe4
    // users, which in turn are kept ahead of completed people. (`CheckResult::new` sorts final
    // observations by key, so priority is proven by which observations survive the 64 KiB cap.)
    assert!(keys.contains(&"person-hr-1500"));
    assert!(keys.contains(&"person-hr-1499"));
    let unmatched_kept = keys
        .iter()
        .filter(|key| key.starts_with("unmatched-knowbe4-user-"))
        .count();
    assert!(unmatched_kept > 0);
    let completed_kept = keys
        .iter()
        .filter(|&&key| {
            key.starts_with("person-hr-") && !matches!(key, "person-hr-1500" | "person-hr-1499")
        })
        .count();
    if unmatched_kept < 200 {
        assert!(keys.contains(&"unmatched-knowbe4-users-not-listed"));
        assert_eq!(completed_kept, 0);
    } else {
        assert!(!keys.contains(&"unmatched-knowbe4-users-not-listed"));
    }
    let verified = portable::verify_judged(
        bytes.as_slice(),
        &digest(&bytes),
        [rules::RULE],
        &[rules::JUDGE],
    )
    .unwrap();
    assert_eq!(verified.outcome, ContractOutcome::Failed);

    // When failing HR people alone exceed 64 KiB, they take priority over individual unmatched
    // KnowBe4 user observations while the summary fact and not-listed count still appear.
    let mut all_overdue_people = Vec::with_capacity(300);
    let mut all_overdue_users = Vec::with_capacity(305);
    let mut all_overdue_enrollments = Vec::with_capacity(300);
    for idx in 1..=300i64 {
        let email = format!("overdue-{idx:04}@northwind.example");
        all_overdue_people.push(hr_person(
            &format!("ov-{idx:04}"),
            HrStatus::Active,
            Some(&email),
            Some(old_start),
            Some("Engineering"),
        ));
        all_overdue_users.push(KnowBe4User {
            id: idx,
            email: Some(email.clone()),
            aliases: vec![],
            first_name: None,
            last_name: None,
            employee_number: None,
            status: Some("active".to_owned()),
            department: Some("Engineering".to_owned()),
            joined_on: None,
            employee_start_date: None,
            archived_at: None,
            last_sign_in: None,
        });
        all_overdue_enrollments.push(TrainingEnrollment {
            enrollment_id: idx,
            campaign_id: Some(1),
            campaign_name: Some("Annual Security Awareness".to_owned()),
            store_purchase_id: Some(1),
            content_type: Some("Store Purchase".to_owned()),
            module_name: Some("2026 Security Awareness Module".to_owned()),
            user_id: Some(idx),
            user_email: Some(email),
            user_employee_number: None,
            enrollment_date: Some(observed_at - ChronoDuration::days(30)),
            start_date: Some(observed_at - ChronoDuration::days(29)),
            completion_date: None,
            status: Some("Past Due".to_owned()),
            time_spent: Some(0),
            policy_acknowledged: None,
        });
    }
    for extra in 1..=5i64 {
        all_overdue_users.push(KnowBe4User {
            id: 20_000 + extra,
            email: Some(format!("extra-leaver-{extra}@northwind.example")),
            aliases: vec![],
            first_name: None,
            last_name: None,
            employee_number: None,
            status: Some("active".to_owned()),
            department: Some("Support".to_owned()),
            joined_on: None,
            employee_start_date: None,
            archived_at: None,
            last_sign_in: None,
        });
    }
    let overdue_inputs = Inputs {
        observed_at,
        roster: Some(RecordedRoster::from(complete_roster(
            Provider::Rippling,
            observed_at,
            all_overdue_people,
        ))),
        hr_roster_conflicts: Vec::new(),
        account: Some(Account {
            name: Some("Northwind Overdue".to_owned()),
            account_type: Some("paid".to_owned()),
            subscription_level: Some("Diamond".to_owned()),
            number_of_seats: Some(500),
            domains: vec!["northwind.example".to_owned()],
        }),
        users: all_overdue_users,
        campaigns: vec![],
        enrollments: all_overdue_enrollments,
        source_error: None,
        failed_endpoint: None,
        observed_any: true,
    };
    let overdue_receipt = Receipt::new(overdue_inputs, &settings);
    let overdue_check = rules::result(
        WORKSPACE,
        "https://us.api.knowbe4.com",
        "KnowBe4 (us)",
        &overdue_receipt.inputs,
        &overdue_receipt.assessment,
        &settings,
        observed_at,
    );
    assert!(portable::fits(WORKSPACE, &overdue_check));
    let overdue_keys: Vec<&str> = overdue_check
        .observations()
        .iter()
        .map(|obs| obs.key.as_str())
        .collect();
    assert!(overdue_keys.contains(&"unmatched-knowbe4-users"));
    assert!(overdue_keys.contains(&"people-not-listed"));
    assert!(overdue_keys.contains(&"unmatched-knowbe4-users-not-listed"));
    let any_unmatched = overdue_keys
        .iter()
        .any(|key| key.starts_with("unmatched-knowbe4-user-"));
    assert!(!any_unmatched);
}

#[derive(Clone, Default)]
struct LogSink(Arc<Mutex<Vec<u8>>>);

impl Write for LogSink {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[tokio::test]
async fn secrets_never_appear_in_receipts_exports_debug_or_logs() {
    let now = Utc::now();
    let fake = FakeKnowBe4::start().await;
    let unique_secret = "kb4-super-secret-sentinel-91ab42ef";
    fake.expect_key(unique_secret);
    fake.serve_all_completed(now);

    let (_dir, file) = secret_file_with(&format!("{unique_secret}\n"));
    let config = Config::fixture_with_backoff(WORKSPACE, fake.origin.clone(), file, FAST_BACKOFF);
    let settings = settings_with(Some(365), Some(30), Some(vec!["elena@northwind.example"]));

    let sink = LogSink::default();
    let sink_clone = sink.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_writer(move || sink_clone.clone())
        .with_ansi(false)
        .finish();
    let _guard = tracing::subscriber::set_default(subscriber);

    let collected = observe(
        &config,
        Some(northwind_roster(now)),
        &settings,
        super::deadline(),
    )
    .await;
    let (bundle, _) = verify_portable(&config, &collected);

    assert_eq!(fake.secrets(), vec![unique_secret.to_owned(); 4]);
    let receipt_json = serde_json::to_string(&collected.receipt).unwrap();
    let export_json = serde_json::to_string(&bundle).unwrap();
    let config_debug = format!("{config:?}");
    let logs = String::from_utf8_lossy(&sink.0.lock().unwrap()).into_owned();

    for haystack in [&receipt_json, &export_json, &config_debug, &logs] {
        assert!(!haystack.contains(unique_secret));
    }
}

#[test]
fn alias_matched_person_unions_primary_email_enrollments_without_user_id() {
    let observed_at = Utc.with_ymd_and_hms(2026, 12, 9, 12, 0, 0).unwrap();
    let today = observed_at.date_naive();
    let primary = "alice@northwind.example";
    let alias = "alice.alias@northwind.example";
    let shared = "shared@northwind.example";
    let full_settings = settings_with(Some(365), Some(30), Some(vec![]));
    let roster = complete_roster(
        Provider::Rippling,
        observed_at,
        vec![hr_person(
            ALICE,
            HrStatus::Active,
            Some(alias),
            Some(today - ChronoDuration::days(120)),
            None,
        )],
    );
    let make_user = |id: i64, email: &str, aliases: &[&str]| KnowBe4User {
        id,
        email: Some(email.to_owned()),
        aliases: aliases.iter().map(|s| (*s).to_owned()).collect(),
        first_name: None,
        last_name: None,
        employee_number: None,
        status: Some("active".to_owned()),
        department: Some("Security".to_owned()),
        joined_on: None,
        employee_start_date: None,
        archived_at: None,
        last_sign_in: None,
    };
    let make_enr = |id: i64, email: &str, status: &str, completed| TrainingEnrollment {
        enrollment_id: id,
        campaign_id: Some(10),
        campaign_name: Some("Annual".to_owned()),
        store_purchase_id: Some(1),
        content_type: Some("Store Purchase".to_owned()),
        module_name: Some("SAT".to_owned()),
        user_id: None,
        user_email: Some(email.to_owned()),
        user_employee_number: None,
        enrollment_date: Some(observed_at - ChronoDuration::days(20)),
        start_date: None,
        completion_date: completed,
        status: Some(status.to_owned()),
        time_spent: Some(600),
        policy_acknowledged: None,
    };
    let make_inputs = |users: Vec<KnowBe4User>, enrollments: Vec<TrainingEnrollment>| Inputs {
        observed_at,
        roster: Some(RecordedRoster::from(roster.clone())),
        hr_roster_conflicts: Vec::new(),
        account: Some(Account {
            name: Some("Northwind".to_owned()),
            account_type: Some("paid".to_owned()),
            subscription_level: Some("Diamond".to_owned()),
            number_of_seats: Some(25),
            domains: vec!["northwind.example".to_owned()],
        }),
        users,
        campaigns: vec![],
        enrollments,
        source_error: None,
        failed_endpoint: None,
        observed_any: true,
    };
    let recent = Some(observed_at - ChronoDuration::days(10));

    // 1. Sole Completed enrollment keyed by primary email (user_id: None) -> Passed.
    let inputs = make_inputs(
        vec![make_user(42, primary, &[alias])],
        vec![make_enr(100, primary, "Completed", recent)],
    );
    let res = assess(&inputs, &full_settings);
    assert_eq!(res.outcome, Outcome::Passed);
    assert_eq!(res.people[0].standing, Standing::Completed);

    // 2. Past Due enrollment keyed by primary email (user_id: None) overrides alias Completed.
    let inputs = make_inputs(
        vec![make_user(42, primary, &[alias])],
        vec![
            make_enr(100, alias, "Completed", recent),
            make_enr(101, primary, "Past Due", None),
        ],
    );
    let res = assess(&inputs, &full_settings);
    assert_eq!(res.outcome, Outcome::Failed);
    assert_eq!(res.people[0].standing, Standing::Overdue);

    // 3. Non-unique primary email shared with another active user is NOT blindly attributed.
    let u1 = make_user(42, shared, &[alias]);
    let u2 = make_user(99, shared, &[]);
    let enr = make_enr(200, shared, "Completed", recent);
    let inputs = make_inputs(vec![u1, u2], vec![enr]);
    let res = assess(&inputs, &full_settings);
    assert_eq!(res.outcome, Outcome::Failed);
    assert_eq!(res.people[0].standing, Standing::NotEnrolled);
}

#[tokio::test]
async fn explicit_terminal_cursor_does_not_fall_through_to_echoed_cursor() {
    let now = Utc::now();
    let email = "alice@northwind.example";
    let roster = complete_roster(
        Provider::Rippling,
        now,
        vec![hr_person(
            ALICE,
            HrStatus::Active,
            Some(email),
            Some(now.date_naive() - ChronoDuration::days(90)),
            None,
        )],
    );
    let settings = settings_with(Some(365), Some(30), Some(vec![]));
    let recent = now - ChronoDuration::days(5);
    let alice_user = user_json(101, Some(email), Some("active"), &[]);
    let alice_enr = enrollment_json(
        9001,
        Some(500),
        Some("Annual"),
        "SAT",
        Some(101),
        Some(email),
        Some("Completed"),
        Some(recent),
    );

    // Top-level next_cursor: null + echoed cursor, nested pagination.next_cursor: null,
    // and x-next-cursor: "" + echoed x-cursor: 0 all terminate cleanly without PaginationGap.
    let fake = FakeKnowBe4::start().await;
    fake.set(
        ACCOUNT_PATH,
        vec![Page::ok(account_json("Northwind", "Diamond", 10))],
    );
    fake.set(
        USERS_FIRST_PAGE,
        vec![
            Page::ok(json!({
                "data": [alice_user],
                "cursor": "0",
                "next_cursor": null,
            }))
            .header("x-cursor", "0"),
        ],
    );
    fake.set(
        CAMPAIGNS_FIRST_PAGE,
        vec![Page::ok(json!({
            "data": [campaign_json(500, "Annual", "In Progress")],
            "pagination": {"cursor": 0, "next_cursor": null},
        }))],
    );
    fake.set(
        ENROLLMENTS_FIRST_PAGE,
        vec![
            Page::ok(json!([alice_enr]))
                .header("x-next-cursor", "")
                .header("x-cursor", "0"),
        ],
    );

    let collected = run_fixture(&fake, Some(roster), &settings).await;
    let got = &collected.receipt.assessment;
    assert_eq!(got.source_error, None);
    assert_eq!(got.outcome, Outcome::Passed);
    assert_eq!(collected.health.state, HealthState::Verified);
}

#[tokio::test]
async fn access_denied_tracks_failed_endpoint_and_per_endpoint_scope_grants() {
    let now = Utc::now();
    let roster = northwind_roster(now);
    let settings = settings_with(Some(365), Some(30), Some(vec![]));
    let empty = || vec![Page::ok(json!([]))];
    let forbidden = || {
        let body = json!({"message": "Forbidden"});
        vec![Page::json_status(StatusCode::FORBIDDEN, body)]
    };

    // 1. 403 on /v1/account -> Account refused, remaining 3 endpoints stay unchecked (None).
    let account_403 = FakeKnowBe4::start().await;
    account_403.set(ACCOUNT_PATH, forbidden());
    let collected = run_fixture(&account_403, Some(roster.clone()), &settings).await;
    let inp = &collected.receipt.inputs;
    let err = inp.source_error;
    assert_eq!(err, Some(SourceError::AccessDenied));
    assert_eq!(inp.failed_endpoint, Some(Endpoint::Account));
    let grants = resolve_scope_grants(inp, collected.failure);
    assert_eq!(grants, [Some(false), None, None, None]);

    // 2. 403 on /v1/training/enrollments (even with empty users & campaigns!) -> first 3 granted.
    let enroll_403 = FakeKnowBe4::start().await;
    enroll_403.set(
        ACCOUNT_PATH,
        vec![Page::ok(account_json("Northwind", "Diamond", 10))],
    );
    enroll_403.set(USERS_FIRST_PAGE, empty());
    enroll_403.set(CAMPAIGNS_FIRST_PAGE, empty());
    enroll_403.set(ENROLLMENTS_FIRST_PAGE, forbidden());
    let collected = run_fixture(&enroll_403, Some(roster), &settings).await;
    let inp = &collected.receipt.inputs;
    let err = inp.source_error;
    let ep = inp.failed_endpoint;
    assert_eq!(err, Some(SourceError::AccessDenied));
    assert_eq!(ep, Some(Endpoint::Enrollments));
    let grants = resolve_scope_grants(inp, collected.failure);
    let expected = [Some(true), Some(true), Some(true), Some(false)];
    assert_eq!(grants, expected);
}

#[tokio::test]
async fn camel_case_pagination_and_exact_500_terminal_page_complete_while_absent_cursor_fails_closed()
 {
    let now = Utc::now();
    let roster = complete_roster(
        Provider::Rippling,
        now,
        vec![hr_person(
            ALICE,
            HrStatus::Active,
            Some("u1@northwind.example"),
            Some(now.date_naive() - ChronoDuration::days(100)),
            None,
        )],
    );
    let settings = settings_with(Some(365), Some(30), Some(vec![]));
    let make_users = |offset: i64| -> Vec<serde_json::Value> {
        (1..=PAGE_LIMIT as i64)
            .map(|i| {
                let id = offset + i;
                user_json(
                    id,
                    Some(&format!("u{id}@northwind.example")),
                    Some("active"),
                    &[],
                )
            })
            .collect()
    };

    // 1. Live camelCase multi-page envelope ending on an exact 500-item page with
    //    `pagination.nextCursor: null` completes cleanly with all 1,000 users.
    let camel_fake = FakeKnowBe4::start().await;
    camel_fake.set(
        ACCOUNT_PATH,
        vec![Page::ok(account_json("Northwind", "Diamond", 1000))],
    );
    camel_fake.set(
        USERS_FIRST_PAGE,
        vec![Page::ok(json!({
            "data": make_users(0),
            "pagination": { "perPage": 500, "nextCursor": "page-2" }
        }))],
    );
    camel_fake.set(
        "/v1/users?cursor=page-2&per_page=500",
        vec![Page::ok(json!({
            "data": make_users(PAGE_LIMIT as i64),
            "pagination": { "perPage": 500, "nextCursor": null }
        }))],
    );
    camel_fake.set(CAMPAIGNS_FIRST_PAGE, vec![Page::ok(json!([]))]);
    camel_fake.set(ENROLLMENTS_FIRST_PAGE, vec![Page::ok(json!([]))]);
    let collected = run_fixture(&camel_fake, Some(roster.clone()), &settings).await;
    assert_eq!(collected.receipt.assessment.source_error, None);
    assert_eq!(collected.receipt.inputs.users.len(), PAGE_LIMIT * 2);

    // 2. Exact 500-item bare array with `x-next-cursor: ""` terminates cleanly.
    let header_end = FakeKnowBe4::start().await;
    header_end.set(
        ACCOUNT_PATH,
        vec![Page::ok(account_json("Northwind", "Diamond", 500))],
    );
    header_end.set(
        USERS_FIRST_PAGE,
        vec![Page::ok(json!(make_users(0))).header("x-next-cursor", "")],
    );
    header_end.set(CAMPAIGNS_FIRST_PAGE, vec![Page::ok(json!([]))]);
    header_end.set(ENROLLMENTS_FIRST_PAGE, vec![Page::ok(json!([]))]);
    let collected = run_fixture(&header_end, Some(roster.clone()), &settings).await;
    assert_eq!(collected.receipt.assessment.source_error, None);
    assert_eq!(collected.receipt.inputs.users.len(), PAGE_LIMIT);

    // 3. Exact 500-item `{ "data": [...] }` envelope with no cursor key and no cursor header
    //    still fails closed with `PaginationGap`.
    let absent_cursor = FakeKnowBe4::start().await;
    absent_cursor.set(
        ACCOUNT_PATH,
        vec![Page::ok(account_json("Northwind", "Diamond", 500))],
    );
    absent_cursor.set(
        USERS_FIRST_PAGE,
        vec![Page::ok(json!({ "data": make_users(0) }))],
    );
    let collected = run_fixture(&absent_cursor, Some(roster), &settings).await;
    assert_eq!(
        collected.receipt.assessment.source_error,
        Some(SourceError::PaginationGap)
    );
}

#[tokio::test]
async fn request_pacer_and_client_enforce_pacing_and_deadline() {
    let fake = FakeKnowBe4::start().await;
    fake.set(
        ACCOUNT_PATH,
        vec![Page::ok(account_json("Northwind", "Diamond", 20))],
    );
    let key = ApiKey::new(super::test_support::API_KEY).unwrap();

    // Production KnowBe4 enables pacing; test fixtures disable pacing.
    let prod_client = KnowBe4::new(fake.origin.clone()).unwrap();
    assert!(prod_client.has_pacer());
    let (_dir, file) = secret_file();
    let fixture = Config::fixture(WORKSPACE, fake.origin.clone(), file.clone());
    assert!(!fixture.knowbe4.has_pacer());
    let backoff_fixture =
        Config::fixture_with_backoff(WORKSPACE, fake.origin.clone(), file, FAST_BACKOFF);
    assert!(!backoff_fixture.knowbe4.has_pacer());

    // Already-expired deadline returns Unavailable without consuming a pacer slot or sending HTTP.
    let expired = tokio::time::Instant::now();
    assert_eq!(
        prod_client.account(&key, expired).await,
        Err(SourceError::Unavailable)
    );
    assert_eq!(fake.hits(ACCOUNT_PATH), 0);

    // Production 1s/60s windows: 4 requests succeed immediately, and a 5th request whose deadline
    // is shorter than the remaining ~1s window fails closed with RateLimited immediately without
    // sending a 5th request or sleeping past the deadline.
    let generous = tokio::time::Instant::now() + Duration::from_secs(5);
    for _ in 0..4 {
        assert!(prod_client.account(&key, generous).await.is_ok());
    }
    assert_eq!(fake.hits(ACCOUNT_PATH), 4);
    let short_start = tokio::time::Instant::now();
    let short_deadline = short_start + Duration::from_millis(50);
    assert_eq!(
        prod_client.account(&key, short_deadline).await,
        Err(SourceError::RateLimited)
    );
    assert!(short_start.elapsed() < Duration::from_millis(50));
    assert_eq!(fake.hits(ACCOUNT_PATH), 4);

    // Fast async pacing across multi-page requests and a 429 retry: 5 pages + 1 retry = 6 HTTP
    // requests with a 20ms second-window must take at least 20ms and collect every page cleanly.
    let paged_fake = FakeKnowBe4::start().await;
    paged_fake.set(
        USERS_FIRST_PAGE,
        vec![Page::ok(json!({
            "data": [user_json(1, Some("u1@northwind.example"), Some("active"), &[])],
            "pagination": { "perPage": 500, "nextCursor": "p2" }
        }))],
    );
    paged_fake.set(
        "/v1/users?cursor=p2&per_page=500",
        vec![
            Page::status(StatusCode::TOO_MANY_REQUESTS),
            Page::ok(json!({
                "data": [user_json(2, Some("u2@northwind.example"), Some("active"), &[])],
                "pagination": { "perPage": 500, "nextCursor": "p3" }
            })),
        ],
    );
    paged_fake.set(
        "/v1/users?cursor=p3&per_page=500",
        vec![Page::ok(json!({
            "data": [user_json(3, Some("u3@northwind.example"), Some("active"), &[])],
            "pagination": { "perPage": 500, "nextCursor": "p4" }
        }))],
    );
    paged_fake.set(
        "/v1/users?cursor=p4&per_page=500",
        vec![Page::ok(json!({
            "data": [user_json(4, Some("u4@northwind.example"), Some("active"), &[])],
            "pagination": { "perPage": 500, "nextCursor": "p5" }
        }))],
    );
    paged_fake.set(
        "/v1/users?cursor=p5&per_page=500",
        vec![Page::ok(json!({
            "data": [user_json(5, Some("u5@northwind.example"), Some("active"), &[])],
            "pagination": { "perPage": 500, "nextCursor": null }
        }))],
    );

    let paced_client = KnowBe4::new(paged_fake.origin.clone())
        .unwrap()
        .with_backoff_unit(Duration::from_millis(1))
        .with_pacing_windows(Duration::from_millis(20), Duration::from_millis(200));
    let start = tokio::time::Instant::now();
    let listing = paced_client
        .users(&key, start + Duration::from_secs(5))
        .await;
    let elapsed = start.elapsed();
    assert_eq!(listing.error, None);
    assert_eq!(listing.items.len(), 5);
    assert!(
        elapsed >= Duration::from_millis(20),
        "expected paced multi-page listing to wait at least 20ms, elapsed {elapsed:?}"
    );
}

#[test]
fn email_fallback_does_not_attribute_conflicting_user_id_enrollments() {
    let observed_at = Utc.with_ymd_and_hms(2026, 12, 9, 12, 0, 0).unwrap();
    let today = observed_at.date_naive();
    let alice_email = "alice@northwind.example";
    let alias = "ops@northwind.example";
    let full_settings = settings_with(Some(365), Some(30), Some(vec![]));
    let roster = complete_roster(
        Provider::Rippling,
        observed_at,
        vec![hr_person(
            ALICE,
            HrStatus::Active,
            Some(alice_email),
            Some(today - ChronoDuration::days(120)),
            None,
        )],
    );
    let make_user_with_status =
        |id: i64, email: &str, status: &str, aliases: &[&str]| KnowBe4User {
            id,
            email: Some(email.to_owned()),
            aliases: aliases.iter().map(|s| (*s).to_owned()).collect(),
            first_name: None,
            last_name: None,
            employee_number: None,
            status: Some(status.to_owned()),
            department: Some("Security".to_owned()),
            joined_on: None,
            employee_start_date: None,
            archived_at: None,
            last_sign_in: None,
        };
    let make_user = |id: i64, email: &str, aliases: &[&str]| {
        make_user_with_status(id, email, "active", aliases)
    };
    let make_enr =
        |id: i64, user_id: Option<i64>, email: &str, status: &str, completed| TrainingEnrollment {
            enrollment_id: id,
            campaign_id: Some(10),
            campaign_name: Some("Annual".to_owned()),
            store_purchase_id: Some(1),
            content_type: Some("Store Purchase".to_owned()),
            module_name: Some("SAT".to_owned()),
            user_id,
            user_email: Some(email.to_owned()),
            user_employee_number: None,
            enrollment_date: Some(observed_at - ChronoDuration::days(20)),
            start_date: Some(observed_at - ChronoDuration::days(19)),
            completion_date: completed,
            status: Some(status.to_owned()),
            time_spent: Some(600),
            policy_acknowledged: None,
        };
    let build_inputs =
        |roster: Recorded, users: Vec<KnowBe4User>, enrollments: Vec<TrainingEnrollment>| Inputs {
            observed_at,
            roster: Some(RecordedRoster::from(roster)),
            hr_roster_conflicts: Vec::new(),
            account: Some(Account {
                name: Some("Northwind".to_owned()),
                account_type: Some("paid".to_owned()),
                subscription_level: Some("Diamond".to_owned()),
                number_of_seats: Some(25),
                domains: vec!["northwind.example".to_owned()],
            }),
            users,
            campaigns: vec![],
            enrollments,
            source_error: None,
            failed_endpoint: None,
            observed_any: true,
        };
    let make_inputs = |enrollments: Vec<TrainingEnrollment>| {
        build_inputs(
            roster.clone(),
            vec![
                make_user(42, alice_email, &[alias]),
                make_user(99, "bob@northwind.example", &[]),
            ],
            enrollments,
        )
    };
    let recent = Some(observed_at - ChronoDuration::days(10));

    // 1. Conflicting user_id (99 != 42) carrying Alice's primary email or alias must NOT produce a
    //    false pass for Alice.
    let inputs = make_inputs(vec![
        make_enr(100, Some(99), alias, "Completed", recent),
        make_enr(101, Some(99), alice_email, "Completed", recent),
    ]);
    let res = assess(&inputs, &full_settings);
    assert_eq!(res.outcome, Outcome::Failed);
    assert_eq!(res.people[0].standing, Standing::NotEnrolled);
    assert_eq!(res.people[0].enrollment_count, 0);

    // 2. Reverse direction: conflicting user_id (99 != 42) Past Due enrolment carrying Alice's
    //    alias must NOT cause a false fail for Alice when Alice completed her own enrolment.
    let inputs = make_inputs(vec![
        make_enr(200, Some(42), alice_email, "Completed", recent),
        make_enr(201, Some(99), alias, "Past Due", None),
    ]);
    let res = assess(&inputs, &full_settings);
    assert_eq!(res.outcome, Outcome::Passed);
    assert_eq!(res.people[0].standing, Standing::Completed);
    assert_eq!(res.people[0].enrollment_count, 1);

    // 3. Enrolment with user_id: None matching Alice's unique alias still attributes to Alice.
    let inputs = make_inputs(vec![make_enr(300, None, alias, "Completed", recent)]);
    let res = assess(&inputs, &full_settings);
    assert_eq!(res.outcome, Outcome::Passed);
    assert_eq!(res.people[0].standing, Standing::Completed);
    assert_eq!(res.people[0].enrollment_count, 1);

    // 4. When active_user is None (absent from /v1/users OR matching only an archived KnowBe4
    //    user), an enrolment owned by another known user (id 99) carrying Alice's email must NOT
    //    be attributed to Alice.
    let absent_users = vec![make_user(99, "bob@northwind.example", &[])];
    let archived_only_users = vec![
        make_user_with_status(77, alice_email, "archived", &[]),
        make_user(99, "bob@northwind.example", &[]),
    ];
    for (users, expected_archived_id) in [
        (absent_users.clone(), None),
        (archived_only_users.clone(), Some(77)),
    ] {
        let inputs = build_inputs(
            roster.clone(),
            users,
            vec![make_enr(400, Some(99), alice_email, "Completed", recent)],
        );
        let res = assess(&inputs, &full_settings);
        assert_eq!(res.outcome, Outcome::Failed);
        assert_eq!(res.people[0].standing, Standing::NotEnrolled);
        assert_eq!(res.people[0].enrollment_count, 0);
        assert_eq!(res.unmatched_roster_people.len(), 1);
        assert_eq!(res.unmatched_roster_people[0].roster_person_id, ALICE);
        assert_eq!(
            res.unmatched_roster_people[0].archived_knowbe4_user_id,
            expected_archived_id
        );
    }

    // 5. Reverse grace case when active_user is None: a new hire within onboarding grace must NOT
    //    inherit a conflicting user's (id 99) Past Due enrolment carrying the new hire's email.
    let grace_roster = complete_roster(
        Provider::Rippling,
        observed_at,
        vec![hr_person(
            ALICE,
            HrStatus::Active,
            Some(alice_email),
            Some(today - ChronoDuration::days(5)),
            None,
        )],
    );
    for users in [absent_users, archived_only_users] {
        let inputs = build_inputs(
            grace_roster.clone(),
            users,
            vec![make_enr(401, Some(99), alice_email, "Past Due", None)],
        );
        let res = assess(&inputs, &full_settings);
        assert_eq!(res.outcome, Outcome::Passed);
        assert_eq!(res.people[0].standing, Standing::WithinOnboardingGrace);
        assert_eq!(res.people[0].enrollment_count, 0);
    }
}

#[test]
fn multi_hr_composed_roster_attributes_sources_overrides_active_and_reports_conflicts() {
    let observed_at = Utc.with_ymd_and_hms(2026, 12, 9, 12, 0, 0).unwrap();
    let today = observed_at.date_naive();
    let old_start = today - ChronoDuration::days(180);
    let recent = Some(observed_at - ChronoDuration::days(10));
    let full_settings = settings_with(Some(365), Some(30), Some(vec![]));

    let make_user = |id: i64, email: &str| KnowBe4User {
        id,
        email: Some(email.to_owned()),
        aliases: Vec::new(),
        first_name: None,
        last_name: None,
        employee_number: None,
        status: Some("active".to_owned()),
        department: Some("Engineering".to_owned()),
        joined_on: None,
        employee_start_date: None,
        archived_at: None,
        last_sign_in: None,
    };
    let make_enr =
        |id: i64, user_id: i64, email: &str, status: &str, completed| TrainingEnrollment {
            enrollment_id: id,
            campaign_id: Some(10),
            campaign_name: Some("Annual".to_owned()),
            store_purchase_id: Some(1),
            content_type: Some("Store Purchase".to_owned()),
            module_name: Some("SAT".to_owned()),
            user_id: Some(user_id),
            user_email: Some(email.to_owned()),
            user_employee_number: None,
            enrollment_date: Some(observed_at - ChronoDuration::days(20)),
            start_date: Some(observed_at - ChronoDuration::days(19)),
            completion_date: completed,
            status: Some(status.to_owned()),
            time_spent: Some(600),
            policy_acknowledged: None,
        };
    let build_inputs = |recorded: Recorded,
                        users: Vec<KnowBe4User>,
                        enrollments: Vec<TrainingEnrollment>| Inputs {
        observed_at,
        roster: Some(RecordedRoster::from(recorded)),
        hr_roster_conflicts: Vec::new(),
        account: Some(Account {
            name: Some("Northwind".to_owned()),
            account_type: Some("paid".to_owned()),
            subscription_level: Some("Diamond".to_owned()),
            number_of_seats: Some(25),
            domains: vec!["northwind.example".to_owned()],
        }),
        users,
        campaigns: Vec::new(),
        enrollments,
        source_error: None,
        failed_endpoint: None,
        observed_any: true,
    };
    let check_and_replay = |inputs: &Inputs| {
        let assessment = assess(inputs, &full_settings);
        let check = rules::result(
            WORKSPACE,
            "knowbe4-us",
            "KnowBe4 (us)",
            inputs,
            &assessment,
            &full_settings,
            observed_at - ChronoDuration::seconds(5),
        );
        let replayed = portable::export(WORKSPACE, &check)
            .unwrap()
            .replay_judged([rules::RULE], &[rules::JUDGE])
            .unwrap()
            .outcome;
        let receipt = Receipt::new(inputs.clone(), &full_settings);
        assert_eq!(receipt.replay_recorded(), Some(assessment.outcome));
        assert_eq!(replayed, assessment.outcome.contract());
        (assessment, check)
    };

    let users = vec![
        make_user(1, "bhr@northwind.example"),
        make_user(2, "deel@northwind.example"),
        make_user(3, "converted@northwind.example"),
        make_user(4, "conflict@northwind.example"),
    ];
    let clean_enrollments = vec![
        make_enr(101, 1, "bhr@northwind.example", "Completed", recent),
        make_enr(102, 2, "deel@northwind.example", "Completed", recent),
        make_enr(103, 3, "converted@northwind.example", "Completed", recent),
    ];

    // 1. Two active HR sources (BambooHR + Deel): disjoint active people + active-overrides-leaver
    //    combine with per-person source provenance -> Passed + offline replay.
    let composed_clean = hr_roster::compose(vec![
        (
            Provider::Bamboohr,
            true,
            Roster {
                as_of: observed_at - ChronoDuration::hours(1),
                complete: true,
                people: vec![
                    hr_person(
                        "b-1",
                        HrStatus::Active,
                        Some("bhr@northwind.example"),
                        Some(old_start),
                        Some("Engineering"),
                    ),
                    hr_person(
                        "b-conv",
                        HrStatus::Active,
                        Some("converted@northwind.example"),
                        Some(old_start),
                        Some("Engineering"),
                    ),
                ],
                sources: Vec::new(),
                conflicts: Vec::new(),
            },
        ),
        (
            Provider::Deel,
            true,
            Roster {
                as_of: observed_at - ChronoDuration::hours(2),
                complete: true,
                people: vec![
                    hr_person(
                        "d-1",
                        HrStatus::Active,
                        Some("deel@northwind.example"),
                        Some(old_start),
                        Some("Operations"),
                    ),
                    hr_person(
                        "d-conv",
                        HrStatus::Leaver,
                        Some("converted@northwind.example"),
                        Some(old_start),
                        Some("Engineering"),
                    ),
                ],
                sources: Vec::new(),
                conflicts: Vec::new(),
            },
        ),
    ]);
    let clean_recorded = composed_clean.single().unwrap().clone();
    let (assessment, check) = check_and_replay(&build_inputs(
        clean_recorded,
        users.clone(),
        clean_enrollments.clone(),
    ));
    assert_eq!(assessment.outcome, Outcome::Passed);
    assert_eq!(
        assessment.roster_source.as_deref(),
        Some("BambooHR and Deel")
    );
    assert_eq!(assessment.in_scope, 3);
    assert_eq!(assessment.completed, 3);
    let roster_obs = check
        .observations()
        .iter()
        .find(|obs| obs.key == "roster")
        .unwrap();
    assert!(
        roster_obs.detail.contains("BambooHR and Deel"),
        "{roster_obs:?}"
    );
    let bhr_obs = check
        .observations()
        .iter()
        .find(|obs| obs.key == "person-bamboohr:b-1")
        .unwrap();
    assert!(bhr_obs.source.contains("BambooHR"), "{bhr_obs:?}");
    assert!(!bhr_obs.source.contains("Deel"), "{bhr_obs:?}");
    let deel_obs = check
        .observations()
        .iter()
        .find(|obs| obs.key == "person-deel:d-1")
        .unwrap();
    assert!(deel_obs.source.contains("Deel"), "{deel_obs:?}");
    assert!(!deel_obs.source.contains("BambooHR"), "{deel_obs:?}");
    let conv_obs = check
        .observations()
        .iter()
        .find(|obs| obs.key == "person-bamboohr:b-conv")
        .unwrap();
    assert!(
        conv_obs.source.contains("BambooHR and Deel"),
        "{conv_obs:?}"
    );

    // 2. Incomplete second HR source fails closed naming the incomplete HR source.
    let incomplete_multi = hr_roster::compose(vec![
        (
            Provider::Bamboohr,
            true,
            Roster {
                as_of: observed_at - ChronoDuration::hours(1),
                complete: true,
                people: vec![hr_person(
                    "b-1",
                    HrStatus::Active,
                    Some("bhr@northwind.example"),
                    Some(old_start),
                    None,
                )],
                sources: Vec::new(),
                conflicts: Vec::new(),
            },
        ),
        (
            Provider::Deel,
            false,
            Roster {
                as_of: observed_at - ChronoDuration::hours(2),
                complete: false,
                people: Vec::new(),
                sources: Vec::new(),
                conflicts: Vec::new(),
            },
        ),
    ]);
    let (inc_assessment, inc_check) = check_and_replay(&build_inputs(
        incomplete_multi.single().unwrap().clone(),
        users.clone(),
        clean_enrollments.clone(),
    ));
    assert_eq!(inc_assessment.outcome, Outcome::InsufficientEvidence);
    assert_eq!(
        inc_assessment.roster_source.as_deref(),
        Some("BambooHR and Deel")
    );
    let people_obs = inc_check
        .observations()
        .iter()
        .find(|obs| obs.key == "people")
        .unwrap();
    assert!(
        people_obs.detail.contains("BambooHR and Deel") && people_obs.detail.contains("Deel"),
        "{people_obs:?}"
    );

    // 3. Conflicting person between sources alongside completed active people prevents false Pass
    //    -> InsufficientEvidence with `hr-roster-conflict-0` and offline replay parity.
    let conflict_with_pass = hr_roster::compose(vec![
        (
            Provider::Bamboohr,
            true,
            Roster {
                as_of: observed_at - ChronoDuration::hours(1),
                complete: true,
                people: vec![
                    hr_person(
                        "b-1",
                        HrStatus::Active,
                        Some("bhr@northwind.example"),
                        Some(old_start),
                        None,
                    ),
                    hr_person(
                        "b-c",
                        HrStatus::Active,
                        Some("conflict@northwind.example"),
                        Some(old_start),
                        None,
                    ),
                ],
                sources: Vec::new(),
                conflicts: Vec::new(),
            },
        ),
        (
            Provider::Deel,
            true,
            Roster {
                as_of: observed_at - ChronoDuration::hours(2),
                complete: true,
                people: vec![hr_person(
                    "d-c",
                    HrStatus::NotStarted,
                    Some("conflict@northwind.example"),
                    Some(today + ChronoDuration::days(10)),
                    None,
                )],
                sources: Vec::new(),
                conflicts: Vec::new(),
            },
        ),
    ]);
    let (conf_assessment, conf_check) = check_and_replay(&build_inputs(
        conflict_with_pass.single().unwrap().clone(),
        users.clone(),
        clean_enrollments.clone(),
    ));
    assert_eq!(conf_assessment.outcome, Outcome::InsufficientEvidence);
    assert_eq!(conf_assessment.undecided, 1);
    assert!(
        conf_assessment
            .unmatched_knowbe4_users
            .iter()
            .all(|u| { u.email.as_deref() != Some("conflict@northwind.example") }),
        "conflicting HR person must not be mislabeled as unmatched KnowBe4 user"
    );
    let conflict_obs = conf_check
        .observations()
        .iter()
        .find(|obs| obs.key == "hr-roster-conflict-0")
        .expect("missing hr-roster-conflict-0");
    assert_eq!(conflict_obs.label, "Conflicting HR record");
    assert!(
        conflict_obs.detail.contains("conflict@northwind.example"),
        "{conflict_obs:?}"
    );

    // 4. Conflicting person alongside a definite Overdue failure preserves Failed and replays.
    let overdue_enrollments = vec![make_enr(101, 1, "bhr@northwind.example", "Past Due", None)];
    let (fail_assessment, fail_check) = check_and_replay(&build_inputs(
        conflict_with_pass.single().unwrap().clone(),
        users.clone(),
        overdue_enrollments,
    ));
    assert_eq!(fail_assessment.outcome, Outcome::Failed);
    assert!(
        fail_check
            .observations()
            .iter()
            .any(|obs| obs.key == "hr-roster-conflict-0")
    );

    // 5. All-conflicting composed roster (`active_people.is_empty() && !conflicts.is_empty()`)
    //    reports HR conflicts with InsufficientEvidence rather than "No active people are in scope".
    let all_conflicting = hr_roster::compose(vec![
        (
            Provider::Bamboohr,
            true,
            Roster {
                as_of: observed_at - ChronoDuration::hours(1),
                complete: true,
                people: vec![hr_person(
                    "b-c",
                    HrStatus::Active,
                    Some("conflict@northwind.example"),
                    Some(old_start),
                    None,
                )],
                sources: Vec::new(),
                conflicts: Vec::new(),
            },
        ),
        (
            Provider::Deel,
            true,
            Roster {
                as_of: observed_at - ChronoDuration::hours(2),
                complete: true,
                people: vec![hr_person(
                    "d-c",
                    HrStatus::NotStarted,
                    Some("conflict@northwind.example"),
                    Some(today + ChronoDuration::days(10)),
                    None,
                )],
                sources: Vec::new(),
                conflicts: Vec::new(),
            },
        ),
    ]);
    let (all_conf_assessment, all_conf_check) = check_and_replay(&build_inputs(
        all_conflicting.single().unwrap().clone(),
        users,
        clean_enrollments,
    ));
    assert_eq!(all_conf_assessment.outcome, Outcome::InsufficientEvidence);
    assert_eq!(all_conf_assessment.in_scope, 1);
    assert_eq!(all_conf_assessment.undecided, 1);
    let people_obs = all_conf_check
        .observations()
        .iter()
        .find(|obs| obs.key == "people")
        .unwrap();
    assert!(
        !people_obs.detail.contains("No active people are in scope"),
        "all-conflicting roster must not report empty roster: {people_obs:?}"
    );
    assert!(
        all_conf_check
            .observations()
            .iter()
            .any(|obs| obs.key == "hr-roster-conflict-0")
    );
}

#[tokio::test]
async fn training_snapshot_fails_closed_on_errors_and_anonymized_console_without_roster() {
    use open_compliance_connectors::training_roster::TrainingStatus;

    let now = Utc.with_ymd_and_hms(2026, 12, 9, 12, 0, 0).unwrap();
    let settings = unset_settings();

    // 1. Clean run with duplicate enrollment_id, cancelled campaign by ID, and cancelled campaign
    //    by unique name (campaign_id: None) -> complete: true with deduplicated active records.
    let fake = FakeKnowBe4::start().await;
    fake.set(
        ACCOUNT_PATH,
        vec![Page::ok(account_json("Northwind Trading", "Diamond", 50))],
    );
    fake.set(
        USERS_FIRST_PAGE,
        vec![Page::ok(json!([
            user_json(101, Some("Alice@Northwind.Example"), Some("active"), &[]),
            user_json(102, Some("bob@northwind.example"), Some("active"), &[]),
        ]))],
    );
    fake.set(
        CAMPAIGNS_FIRST_PAGE,
        vec![Page::ok(json!([
            campaign_json(1, "Annual Security Awareness", "In Progress"),
            campaign_json(2, "Cancelled By Id", "Cancelled"),
            campaign_json(3, "Cancelled By Name Only", "Canceled"),
        ]))],
    );
    fake.set(
        ENROLLMENTS_FIRST_PAGE,
        vec![Page::ok(json!([
            // Duplicate enrollment_id=10: later entry wins.
            enrollment_json(
                10,
                Some(1),
                Some("Annual Security Awareness"),
                "2026 Module",
                Some(101),
                None,
                Some("Not Started"),
                None,
            ),
            enrollment_json(
                10,
                Some(1),
                Some("Annual Security Awareness"),
                "2026 Module",
                Some(101),
                None,
                Some("Completed"),
                Some(now - ChronoDuration::days(3)),
            ),
            // Cancelled by campaign_id -> ignored.
            enrollment_json(
                11,
                Some(2),
                Some("Cancelled By Id"),
                "Old Module",
                Some(102),
                Some("bob@northwind.example"),
                Some("Past Due"),
                None,
            ),
            // Cancelled by unique campaign name with campaign_id: None -> ignored.
            enrollment_json(
                12,
                None,
                Some("Cancelled By Name Only"),
                "Legacy Module",
                Some(102),
                Some("bob@northwind.example"),
                Some("Past Due"),
                None,
            ),
        ]))],
    );
    let clean = run_fixture(&fake, None, &settings).await;
    let clean_snap = super::training_snapshot_from_run(&clean);
    assert!(clean_snap.complete);
    assert_eq!(clean_snap.records.len(), 1);
    assert_eq!(clean_snap.records[0].work_email, "alice@northwind.example");
    assert_eq!(clean_snap.records[0].record_id, "10");
    assert_eq!(clean_snap.records[0].status, TrainingStatus::Completed);

    // 2. Failed run (HTTP 500 on enrollments) -> complete: false, records: [].
    fake.set(
        ENROLLMENTS_FIRST_PAGE,
        vec![Page::raw(StatusCode::INTERNAL_SERVER_ERROR, "boom")],
    );
    let failed = run_fixture(&fake, None, &settings).await;
    let failed_snap = super::training_snapshot_from_run(&failed);
    assert!(!failed_snap.complete);
    assert!(failed_snap.records.is_empty());

    // 3. Anonymized console (active user missing email) WITH roster: None ->
    //    `assessment.anonymized_console` was skipped due to absent roster, yet
    //    `training_snapshot_from_run` MUST still fail closed (`complete: false, records: []`).
    fake.set(
        USERS_FIRST_PAGE,
        vec![Page::ok(json!([user_json(101, None, Some("active"), &[])]))],
    );
    fake.set(
        ENROLLMENTS_FIRST_PAGE,
        vec![Page::ok(json!([enrollment_json(
            20,
            Some(1),
            Some("Annual Security Awareness"),
            "2026 Module",
            Some(101),
            Some("alice@northwind.example"),
            Some("Completed"),
            Some(now - ChronoDuration::days(1)),
        )]))],
    );
    let anon = run_fixture(&fake, None, &settings).await;
    assert!(!anon.receipt.assessment.anonymized_console);
    let anon_snap = super::training_snapshot_from_run(&anon);
    assert!(!anon_snap.complete);
    assert!(anon_snap.records.is_empty());

    // 4. Non-cancelled enrollment whose user_id cannot resolve to any valid email (roster: None)
    //    MUST fail closed instead of skipping the enrollment.
    fake.set(
        USERS_FIRST_PAGE,
        vec![Page::ok(json!([user_json(
            101,
            Some("alice@northwind.example"),
            Some("active"),
            &[],
        )]))],
    );
    fake.set(
        ENROLLMENTS_FIRST_PAGE,
        vec![Page::ok(json!([enrollment_json(
            21,
            Some(1),
            Some("Annual Security Awareness"),
            "2026 Module",
            Some(999),
            None,
            Some("Completed"),
            Some(now - ChronoDuration::days(1)),
        )]))],
    );
    let unresolved = run_fixture(&fake, None, &settings).await;
    let unresolved_snap = super::training_snapshot_from_run(&unresolved);
    assert!(!unresolved_snap.complete);
    assert!(unresolved_snap.records.is_empty());
}

#[tokio::test]
async fn training_snapshot_resolves_user_id_first_and_prefers_campaign_lookup_over_module_name() {
    use open_compliance_connectors::training_roster::{TrainingRecord, TrainingStatus};

    let now = Utc.with_ymd_and_hms(2026, 12, 9, 12, 0, 0).unwrap();
    let completed_at = now - ChronoDuration::days(2);
    let settings = unset_settings();

    let fake = FakeKnowBe4::start().await;
    fake.set(
        ACCOUNT_PATH,
        vec![Page::ok(account_json("Northwind Trading", "Diamond", 50))],
    );
    fake.set(
        USERS_FIRST_PAGE,
        vec![Page::ok(json!([
            user_json(101, Some("alice@northwind.example"), Some("active"), &[]),
            user_json(102, Some("bob@northwind.example"), Some("active"), &[]),
            // Archived known user with no email or aliases.
            user_json(103, None, Some("archived"), &[]),
            // User whose primary email was renamed after earlier enrolments were stamped.
            user_json(
                104,
                Some("Carol.New@Northwind.Example"),
                Some("active"),
                &[]
            ),
        ]))],
    );
    fake.set(
        CAMPAIGNS_FIRST_PAGE,
        vec![Page::ok(json!([
            campaign_json(1, "Annual Security Awareness", "In Progress"),
            campaign_json(2, "   ", "In Progress"),
        ]))],
    );
    fake.set(
        ENROLLMENTS_FIRST_PAGE,
        vec![Page::ok(json!([
            // 1. Conflicting user_id (Bob) vs user_email (Alice): must attribute to Bob, NEVER Alice.
            enrollment_json(
                30,
                Some(1),
                None,
                "Generic Phishing Module",
                Some(102),
                Some("alice@northwind.example"),
                Some("Completed"),
                Some(completed_at),
            ),
            // 2. Archived known user without email carrying Alice's email: must skip, NEVER attribute to Alice.
            enrollment_json(
                31,
                Some(1),
                Some("Annual Security Awareness"),
                "Generic Phishing Module",
                Some(103),
                Some("alice@northwind.example"),
                Some("Completed"),
                Some(completed_at),
            ),
            // 3. Renamed user email + blank campaign_name: resolves to current email & campaign_id name.
            enrollment_json(
                32,
                Some(1),
                Some("   "),
                "Generic Phishing Module",
                Some(104),
                Some("carol.old@northwind.example"),
                Some("Completed"),
                Some(completed_at),
            ),
            // 4. Unknown user_id (not in /v1/users) with valid user_email falls back to user_email;
            //    explicit campaign_name takes precedence over campaigns_by_id and module_name.
            enrollment_json(
                33,
                Some(1),
                Some("Explicit Campaign Title"),
                "Generic Phishing Module",
                Some(999),
                Some("Dan@Northwind.Example"),
                Some("Passed"),
                Some(completed_at),
            ),
            // 5. Blank campaign name in campaigns_by_id falls back to module_name.
            enrollment_json(
                34,
                Some(2),
                None,
                "Fallback Module Title",
                Some(102),
                None,
                Some("Completed"),
                Some(completed_at),
            ),
            // 6. Missing campaign_id and campaign_name falls back to module_name.
            enrollment_json(
                35,
                None,
                None,
                "Standalone Module",
                None,
                Some("eve@northwind.example"),
                Some("Completed"),
                Some(completed_at),
            ),
        ]))],
    );

    let collected = run_fixture(&fake, None, &settings).await;
    let snap = super::training_snapshot_from_run(&collected);
    assert!(snap.complete);
    assert_eq!(snap.records.len(), 5, "{:?}", snap.records);

    // Alice must NOT inherit Bob's completion or the archived user's completion.
    assert!(
        snap.records
            .iter()
            .all(|record| record.work_email != "alice@northwind.example"),
        "alice must not inherit another user's completion: {:?}",
        snap.records
    );

    let by_id: BTreeMap<&str, &TrainingRecord> = snap
        .records
        .iter()
        .map(|record| (record.record_id.as_str(), record))
        .collect();

    // Conflicting user_id vs user_email resolves to Bob, and campaign_id beats module_name.
    assert_eq!(by_id["30"].work_email, "bob@northwind.example");
    assert_eq!(
        by_id["30"].content_name.as_deref(),
        Some("Annual Security Awareness")
    );
    assert_eq!(by_id["30"].status, TrainingStatus::Completed);

    // Archived known user without email is skipped cleanly.
    assert!(!by_id.contains_key("31"));

    // Renamed user resolves to current normalized email; whitespace campaign_name uses campaign_id.
    assert_eq!(by_id["32"].work_email, "carol.new@northwind.example");
    assert_eq!(
        by_id["32"].content_name.as_deref(),
        Some("Annual Security Awareness")
    );

    // Unknown user_id falls back to enrollment.user_email; explicit campaign_name wins.
    assert_eq!(by_id["33"].work_email, "dan@northwind.example");
    assert_eq!(
        by_id["33"].content_name.as_deref(),
        Some("Explicit Campaign Title")
    );

    // Blank campaign name and absent campaign_id both fall back to module_name.
    assert_eq!(by_id["34"].work_email, "bob@northwind.example");
    assert_eq!(
        by_id["34"].content_name.as_deref(),
        Some("Fallback Module Title")
    );
    assert_eq!(by_id["35"].work_email, "eve@northwind.example");
    assert_eq!(
        by_id["35"].content_name.as_deref(),
        Some("Standalone Module")
    );
}

#[test]
fn aliased_user_shared_with_conflicting_hr_person_is_ambiguous_not_failed() {
    let observed_at = Utc.with_ymd_and_hms(2026, 12, 9, 12, 0, 0).unwrap();
    let today = observed_at.date_naive();
    let old_start = today - ChronoDuration::days(180);
    let settings = settings_with(Some(365), Some(30), Some(Vec::new()));

    // KnowBe4 user 101 holds primary email alice@northwind.example AND alias
    // conflict@northwind.example, with a Past Due enrollment.
    let composed = hr_roster::compose(vec![
        (
            Provider::Bamboohr,
            true,
            Roster {
                as_of: observed_at - ChronoDuration::hours(1),
                complete: true,
                people: vec![
                    hr_person(
                        "b-alice",
                        HrStatus::Active,
                        Some("alice@northwind.example"),
                        Some(old_start),
                        Some("Engineering"),
                    ),
                    hr_person(
                        "b-conf",
                        HrStatus::Active,
                        Some("conflict@northwind.example"),
                        Some(old_start),
                        Some("Engineering"),
                    ),
                ],
                sources: Vec::new(),
                conflicts: Vec::new(),
            },
        ),
        (
            Provider::Deel,
            true,
            Roster {
                as_of: observed_at - ChronoDuration::hours(2),
                complete: true,
                people: vec![hr_person(
                    "d-conf",
                    HrStatus::NotStarted,
                    Some("conflict@northwind.example"),
                    Some(today + ChronoDuration::days(10)),
                    Some("Engineering"),
                )],
                sources: Vec::new(),
                conflicts: Vec::new(),
            },
        ),
    ]);

    let inputs = Inputs {
        observed_at,
        roster: Some(RecordedRoster::from(composed.single().unwrap().clone())),
        hr_roster_conflicts: Vec::new(),
        account: Some(Account {
            name: Some("Northwind Aliased".to_owned()),
            account_type: Some("paid".to_owned()),
            subscription_level: Some("Diamond".to_owned()),
            number_of_seats: Some(50),
            domains: vec!["northwind.example".to_owned()],
        }),
        users: vec![KnowBe4User {
            id: 101,
            email: Some("alice@northwind.example".to_owned()),
            aliases: vec!["conflict@northwind.example".to_owned()],
            first_name: None,
            last_name: None,
            employee_number: None,
            status: Some("active".to_owned()),
            department: Some("Engineering".to_owned()),
            joined_on: None,
            employee_start_date: None,
            archived_at: None,
            last_sign_in: None,
        }],
        campaigns: vec![TrainingCampaign {
            campaign_id: 1,
            name: "Annual Security Awareness".to_owned(),
            status: Some("In Progress".to_owned()),
            duration_type: None,
            start_date: None,
            end_date: None,
            relative_duration: None,
            auto_enroll: Some(true),
        }],
        enrollments: vec![TrainingEnrollment {
            enrollment_id: 1,
            campaign_id: Some(1),
            campaign_name: Some("Annual Security Awareness".to_owned()),
            store_purchase_id: Some(1),
            content_type: Some("Store Purchase".to_owned()),
            module_name: Some("2026 Security Awareness".to_owned()),
            user_id: Some(101),
            user_email: Some("alice@northwind.example".to_owned()),
            user_employee_number: None,
            enrollment_date: Some(observed_at - ChronoDuration::days(30)),
            start_date: Some(observed_at - ChronoDuration::days(29)),
            completion_date: None,
            status: Some("Past Due".to_owned()),
            time_spent: Some(0),
            policy_acknowledged: None,
        }],
        source_error: None,
        failed_endpoint: None,
        observed_any: true,
    };

    let assessment = assess(&inputs, &settings);
    assert_eq!(
        assessment.outcome,
        Outcome::InsufficientEvidence,
        "aliased KnowBe4 user shared with conflicting HR person must be Ambiguous, never Failed"
    );
    assert_eq!(assessment.overdue, 0);
    assert_eq!(assessment.people.len(), 1);
    assert_eq!(assessment.people[0].standing, Standing::Ambiguous);

    let check = rules::result(
        WORKSPACE,
        "https://us.api.knowbe4.com",
        "KnowBe4 (us)",
        &inputs,
        &assessment,
        &settings,
        observed_at - ChronoDuration::seconds(5),
    );
    let bundle = portable::export(WORKSPACE, &check).unwrap();
    let bytes = serde_json::to_vec(&bundle).unwrap();
    let verified = portable::verify_judged(
        bytes.as_slice(),
        &digest(&bytes),
        [rules::RULE],
        &[rules::JUDGE],
    )
    .unwrap();
    assert_eq!(verified.outcome, ContractOutcome::InsufficientEvidence);
}
