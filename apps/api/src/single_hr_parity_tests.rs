//! Consolidated cross-consumer single-HR `origin/main` (`cf7574966`) byte-for-byte parity tests
//! (`412-13`), updated for shared leaver keys and single-source Heroku removal evidence.
//!
//! When a workspace uses a single HR source (`roster.sources.is_empty()`), every HR-roster
//! consumer must preserve its exact pre-PR `CheckResult` JSON shape, observation strings,
//! descriptions, judged payloads, and record-addressed SHA-256 `check_id`.
//!
//! All 13 affected consumers are pinned across this module and the sibling AWS crate test:
//! 1. KnowBe4 (`knowbe4_single_hr_complete_and_incomplete_origin_main_parity`)
//! 2. 1Password (`onepassword_single_hr_complete_and_incomplete_origin_main_parity`)
//! 3. AWS IAM Identity Center (tested directly in
//!    `open_compliance_aws::aws_connector::tests::identity_center::leavers_single_hr_byte_for_byte_origin_main_parity`,
//!    where `aws_connector::collect` is `pub(crate)`)
//! 4. Render — both `render-leavers-removed` and `render-members-linked-to-people`
//!    (`render_single_hr_complete_and_incomplete_origin_main_parity`)
//! 5. Supabase (`supabase_single_hr_complete_and_incomplete_origin_main_parity`)
//! 6. GitHub (`github_single_hr_complete_and_incomplete_origin_main_parity`)
//! 7. Cloudflare (`cloudflare_single_hr_complete_and_incomplete_origin_main_parity`)
//! 8. Netlify (`netlify_single_hr_complete_and_incomplete_origin_main_parity`)
//! 9. Vercel (`vercel_single_hr_complete_and_incomplete_origin_main_parity`)
//! 10. Azure DevOps (`azure_devops_offline_single_hr_parity` + DB-backed
//!     `azure_devops_single_hr_complete_and_incomplete_origin_main_parity`)
//! 11. Bitbucket (`bitbucket_single_hr_complete_and_incomplete_origin_main_parity`)
//! 12. Heroku (`heroku_single_hr_complete_and_incomplete_origin_main_parity`)
//! 13. MongoDB Atlas (`mongodb_atlas_single_hr_complete_and_incomplete_origin_main_parity`)

use open_compliance_core::canonical_json::hex_lower;
use std::{collections::BTreeMap, fs};

use axum::{
    Extension, Router,
    body::{Body, to_bytes},
    http::{Request, StatusCode, header},
};
use chrono::{DateTime, Days, NaiveDate, Utc};
use open_compliance_connectors::{
    connector_contract::{
        CheckResult, Collection, CollectionRun, Coverage, CoverageReason, Observation, Outcome,
        Provider, RuleIdentity, Target, catalog::CatalogRule, portable,
    },
    hr_roster,
    test_settings::{self, Change, Settings, TestParameterValue},
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use sqlx::PgPool;
use tower::ServiceExt;

use crate::{
    access::{self, Role},
    azure_devops::{
        self, Config as AdoConfig, Trigger as AdoTrigger,
        auth::AuthKind as AdoAuthKind,
        rules as ado_rules, store as ado_store,
        test_support::{FakeAdo, ScriptedResponse},
    },
    bitbucket::{
        Config as BitbucketConfig, rules as bb_rules,
        test_support::{
            FakeBitbucket, TEST_ACCOUNT_EMAIL as BB_BOT_EMAIL, TEST_BB_WORKSPACE as BB_WORKSPACE,
            TEST_TOKEN as BB_TOKEN, USER_BEN_UUID as BB_BEN_UUID,
        },
    },
    cloudflare::rules as cf_rules,
    github_tests::{
        evaluate::Account as GhAccount, linked_people as gh_linked,
        rules::ACCOUNTS_LINKED_TO_PEOPLE as GH_LINKED_RULE,
    },
    heroku_connector::{
        Config as HerokuConfig, rules as heroku_rules,
        test_support::{FakeHeroku, TOKEN as HEROKU_TOKEN, northwind_parameters as heroku_params},
    },
    knowbe4::rules as kb4_rules,
    mongodb_atlas_connector::{
        Config as AtlasConfig, rules as atlas_rules,
        test_support::{
            CLIENT_ID as ATLAS_CLIENT_ID, CLIENT_SECRET as ATLAS_CLIENT_SECRET, FakeMongodbAtlas,
            ORG_ID as ATLAS_ORG_ID, ORG_NAME as ATLAS_ORG_NAME,
            compliant_parameters as atlas_params,
        },
    },
    netlify::rules as netlify_rules,
    onepassword::rules as op_rules,
    render_connector::rules as render_rules,
    supabase::rules as supabase_rules,
    test_catalog::tests::{app, database, sign_in},
    vercel::rules as vercel_rules,
};

const WORKSPACE: &str = "northwind";
const ORIGIN: &str = "http://127.0.0.1:3000";

fn ts(value: &str) -> DateTime<Utc> {
    DateTime::parse_from_rfc3339(value)
        .unwrap()
        .with_timezone(&Utc)
}

fn day(value: &str) -> NaiveDate {
    NaiveDate::parse_from_str(value, "%Y-%m-%d").unwrap()
}

fn unique_workspace(prefix: &str) -> String {
    let token = access::random_token().unwrap();
    format!("{prefix}-{}", &token[..24])
}

fn single_hr_person(
    id: &str,
    status: hr_roster::Status,
    source_status: &str,
    start_date: Option<NaiveDate>,
    end_date: Option<NaiveDate>,
    work_email: Option<&str>,
) -> hr_roster::Person {
    hr_roster::Person {
        id: id.to_owned(),
        status,
        source_status: source_status.to_owned(),
        start_date,
        end_date,
        work_email: work_email.map(str::to_owned),
        manager_id: None,
        department: None,
        title: None,
        sources: Vec::new(),
        country: None,
        candidate_id: None,
        screening: None,
    }
}

fn single_hr_roster(
    as_of: DateTime<Utc>,
    complete: bool,
    people: Vec<hr_roster::Person>,
) -> hr_roster::Roster {
    hr_roster::Roster {
        as_of,
        complete,
        people,
        sources: Vec::new(),
        conflicts: Vec::new(),
    }
}

fn catalog_rule(catalog: &[CatalogRule], rule_id: &str) -> RuleIdentity {
    catalog
        .iter()
        .find(|entry| entry.rule.id == rule_id)
        .unwrap_or_else(|| panic!("missing catalog rule {rule_id}"))
        .rule
}

fn sha256_check_id(rule: RuleIdentity, record: &Value) -> String {
    let mut canonical = record.clone();
    canonical.sort_all_objects();
    let digest = Sha256::digest(serde_json::to_vec(&canonical).unwrap());
    format!("{}-{}", rule.check_prefix, hex_lower(digest))
}

fn assert_origin_main_parity(
    label: &str,
    actual: &CheckResult,
    expected: &CheckResult,
    rule: RuleIdentity,
    judges: &[portable::Judge],
) {
    let actual_bundle = portable::export(WORKSPACE, actual).expect("actual exports");
    let expected_bundle = portable::export(WORKSPACE, expected).expect("expected exports");

    assert_eq!(
        actual_bundle.record, expected_bundle.record,
        "{label}: single-HR CheckResult JSON drifted from origin/main"
    );
    assert_eq!(
        actual_bundle.check_id, expected_bundle.check_id,
        "{label}: single-HR check_id drifted from origin/main"
    );
    assert_eq!(
        actual_bundle.check_id,
        sha256_check_id(rule, &expected_bundle.record),
        "{label}: single-HR check_id does not match canonical SHA-256 of expected record"
    );
    assert_eq!(
        actual.description(),
        expected.description(),
        "{label}: single-HR description drifted from origin/main"
    );
    let verified = actual_bundle
        .replay_judged([rule], judges)
        .unwrap_or_else(|err| panic!("{label}: portable replay_judged failed: {err}"));
    assert_eq!(verified.outcome, expected.outcome(), "{label}: outcome");
}

fn assert_persisted_origin_main_parity(
    label: &str,
    workspace: &str,
    actual_check_id: &str,
    actual_record: &Value,
    expected: &CheckResult,
    rule: RuleIdentity,
    judges: &[portable::Judge],
) {
    let expected_bundle = portable::export(workspace, expected).expect("expected exports");
    let mut actual_canonical = actual_record.clone();
    actual_canonical.sort_all_objects();

    assert_eq!(
        actual_canonical, expected_bundle.record,
        "{label}: persisted single-HR CheckResult JSON drifted from origin/main"
    );
    assert_eq!(
        actual_check_id, expected_bundle.check_id,
        "{label}: persisted single-HR check_id drifted from origin/main"
    );
    assert_eq!(
        actual_check_id,
        sha256_check_id(rule, &expected_bundle.record),
        "{label}: persisted check_id does not match canonical SHA-256 of expected record"
    );
    let verified = expected_bundle
        .replay_judged([rule], judges)
        .unwrap_or_else(|err| panic!("{label}: portable replay_judged failed: {err}"));
    assert_eq!(verified.outcome, expected.outcome(), "{label}: outcome");
}

fn run_timestamps(record: &Value) -> (DateTime<Utc>, DateTime<Utc>) {
    let started_at = ts(record["run"]["startedAt"].as_str().expect("startedAt"));
    let finished_at = ts(record["run"]["finishedAt"].as_str().expect("finishedAt"));
    (started_at, finished_at)
}

fn obs(
    key: &str,
    label: &str,
    detail: impl Into<String>,
    source: impl Into<String>,
    observed_at: DateTime<Utc>,
) -> Observation {
    Observation {
        key: key.to_owned(),
        label: label.to_owned(),
        detail: detail.into(),
        source: source.into(),
        observed_at,
    }
}

async fn post_json(app: &Router, path: &str, cookie: &str, body: Value) -> (StatusCode, Value) {
    let response = app
        .clone()
        .oneshot(
            Request::post(path)
                .header(header::ORIGIN, ORIGIN)
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::COOKIE, cookie)
                .body(Body::from(body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    let status = response.status();
    let bytes = to_bytes(response.into_body(), 4 * 1024 * 1024)
        .await
        .unwrap();
    let value = if bytes.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(&bytes)
            .unwrap_or_else(|_| Value::String(String::from_utf8_lossy(&bytes).into_owned()))
    };
    (status, value)
}

async fn post_empty(app: &Router, path: &str, cookie: &str) -> (StatusCode, Value) {
    let response = app
        .clone()
        .oneshot(
            Request::post(path)
                .header(header::ORIGIN, ORIGIN)
                .header(header::COOKIE, cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let status = response.status();
    let bytes = to_bytes(response.into_body(), 4 * 1024 * 1024)
        .await
        .unwrap();
    let value = if bytes.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(&bytes)
            .unwrap_or_else(|_| Value::String(String::from_utf8_lossy(&bytes).into_owned()))
    };
    (status, value)
}

async fn fetch_single_record(pool: &PgPool, workspace: &str, rule_id: &str) -> (String, Value) {
    sqlx::query_as(
        "SELECT check_id, record
         FROM connector_check_records
         WHERE workspace_id = $1 AND rule_id = $2",
    )
    .bind(workspace)
    .bind(rule_id)
    .fetch_one(pool)
    .await
    .unwrap_or_else(|err| panic!("missing check record for {workspace}/{rule_id}: {err}"))
}

// =============================================================================
// 1. KnowBe4 (`knowbe4-training-completion`)
// =============================================================================

#[test]
fn knowbe4_single_hr_complete_and_incomplete_origin_main_parity() {
    let as_of = ts("2026-12-06T11:00:00Z");
    let started_at = ts("2026-12-06T11:55:00Z");
    let finished_at = ts("2026-12-06T12:00:00Z");
    let settings = Settings::defaults(kb4_rules::PARAMETERS.parameters)
        .with(
            kb4_rules::TRAINING_WINDOW_DAYS.key,
            TestParameterValue::Days { days: 365 },
        )
        .with(
            kb4_rules::ONBOARDING_GRACE_DAYS.key,
            TestParameterValue::Days { days: 30 },
        )
        .with(
            kb4_rules::EXCLUDED_EMAILS.key,
            TestParameterValue::Names { names: Vec::new() },
        );

    let account = kb4_rules::Account {
        name: Some("Northwind".to_owned()),
        account_type: Some("paid".to_owned()),
        subscription_level: Some("Diamond".to_owned()),
        number_of_seats: Some(50),
        domains: vec!["northwind.example".to_owned()],
    };
    let users = vec![kb4_rules::KnowBe4User {
        id: 101,
        email: Some("ada@northwind.example".to_owned()),
        aliases: Vec::new(),
        first_name: Some("Ada".to_owned()),
        last_name: Some("Lovelace".to_owned()),
        employee_number: None,
        status: Some("active".to_owned()),
        department: Some("Engineering".to_owned()),
        joined_on: None,
        employee_start_date: None,
        archived_at: None,
        last_sign_in: None,
    }];
    let campaigns = vec![kb4_rules::TrainingCampaign {
        campaign_id: 10,
        name: "Annual Security 2026".to_owned(),
        status: Some("In Progress".to_owned()),
        duration_type: Some("Relative Duration".to_owned()),
        start_date: Some(ts("2026-01-01T00:00:00Z")),
        end_date: None,
        relative_duration: Some("30 days".to_owned()),
        auto_enroll: Some(true),
    }];
    let enrollments = vec![kb4_rules::TrainingEnrollment {
        enrollment_id: 501,
        campaign_id: Some(10),
        campaign_name: Some("Annual Security 2026".to_owned()),
        store_purchase_id: Some(77),
        content_type: Some("Uploaded Content".to_owned()),
        module_name: Some("Phishing Basics".to_owned()),
        user_id: Some(101),
        user_email: Some("ada@northwind.example".to_owned()),
        user_employee_number: None,
        enrollment_date: Some(ts("2026-11-01T10:00:00Z")),
        start_date: Some(ts("2026-11-01T10:30:00Z")),
        completion_date: Some(ts("2026-11-02T11:00:00Z")),
        status: Some("Passed".to_owned()),
        time_spent: Some(1800),
        policy_acknowledged: Some(false),
    }];

    // Complete single-HR roster
    let complete_inputs = kb4_rules::Inputs {
        observed_at: finished_at,
        roster: Some(kb4_rules::RecordedRoster {
            provider: Provider::Rippling,
            roster: single_hr_roster(
                as_of,
                true,
                vec![single_hr_person(
                    "p-1",
                    hr_roster::Status::Active,
                    "ACTIVE",
                    Some(day("2026-01-15")),
                    None,
                    Some("ada@northwind.example"),
                )],
            ),
        }),
        hr_roster_conflicts: Vec::new(),
        account: Some(account),
        users,
        campaigns,
        enrollments,
        source_error: None,
        failed_endpoint: None,
        observed_any: true,
    };
    let complete_assessment = kb4_rules::assess(&complete_inputs, &settings);
    let actual_complete = kb4_rules::result(
        WORKSPACE,
        "us",
        "KnowBe4 US",
        &complete_inputs,
        &complete_assessment,
        &settings,
        started_at,
    );

    let expected_complete = CheckResult::new(
        Collection {
            rule: kb4_rules::RULE,
            target: Target {
                id: "us".to_owned(),
                name: "KnowBe4 US".to_owned(),
            },
            run: CollectionRun {
                requested_scope: vec![
                    "account".to_owned(),
                    "hr_roster".to_owned(),
                    "training_campaigns".to_owned(),
                    "training_enrollments".to_owned(),
                    "users".to_owned(),
                ],
                window_from: None,
                as_of: finished_at,
                collector_version: kb4_rules::COLLECTOR_VERSION,
                started_at,
                finished_at,
            },
            coverage: Coverage::complete(),
        },
        Outcome::Passed,
        vec![
            obs(
                "people",
                "Active people",
                "1 of 1 active people in scope completed training in the window; 0 within onboarding grace, 0 overdue, 0 incomplete, 0 not enrolled, 0 undecided, 0 excluded.",
                kb4_rules::SOURCE,
                finished_at,
            ),
            obs(
                "account",
                "KnowBe4 account",
                "Account Northwind; subscription Diamond; 1 training campaigns observed (0 cancelled ignored).",
                kb4_rules::SOURCE,
                finished_at,
            ),
            obs(
                "roster",
                "People roster",
                "Read from Rippling on 6 Dec 2026, 11:00 UTC: 1 people recorded.",
                "Rippling people roster",
                finished_at,
            ),
            obs(
                "person-p-1",
                "Person ada@northwind.example",
                "HR start 15 Jan 2026; matched KnowBe4 user 101 (active); enrolment 501 (enrolled 1 Nov 2026, 10:00 UTC, started 1 Nov 2026, 10:30 UTC); campaign Annual Security 2026; module Phishing Basics; status Passed; latest completion 2 Nov 2026, 11:00 UTC; 1 enrolments. Completed security awareness training within the configured window.",
                "KnowBe4 Reporting API, HR person p-1",
                finished_at,
            ),
        ],
        "KnowBe4 security awareness training completion of the 1 active people in scope."
            .to_owned(),
    )
    .with_judged(
        serde_json::to_value(kb4_rules::JudgedInputs {
            judged: true,
            completed_only_dated_count: 1,
            oldest_dated_completion_at: Some(ts("2026-11-02T11:00:00Z")),
            ..kb4_rules::JudgedInputs::default()
        })
        .unwrap(),
    )
    .with_settings(settings.clone());

    assert_origin_main_parity(
        "knowbe4 single-HR complete",
        &actual_complete,
        &expected_complete,
        kb4_rules::RULE,
        &[kb4_rules::JUDGE],
    );

    // Incomplete single-HR roster
    let incomplete_inputs = kb4_rules::Inputs {
        roster: Some(kb4_rules::RecordedRoster {
            provider: Provider::Rippling,
            roster: single_hr_roster(as_of, false, Vec::new()),
        }),
        ..complete_inputs
    };
    let incomplete_assessment = kb4_rules::assess(&incomplete_inputs, &settings);
    let actual_incomplete = kb4_rules::result(
        WORKSPACE,
        "us",
        "KnowBe4 US",
        &incomplete_inputs,
        &incomplete_assessment,
        &settings,
        started_at,
    );

    let expected_incomplete = CheckResult::new(
        Collection {
            rule: kb4_rules::RULE,
            target: Target {
                id: "us".to_owned(),
                name: "KnowBe4 US".to_owned(),
            },
            run: CollectionRun {
                requested_scope: vec![
                    "account".to_owned(),
                    "hr_roster".to_owned(),
                    "training_campaigns".to_owned(),
                    "training_enrollments".to_owned(),
                    "users".to_owned(),
                ],
                window_from: None,
                as_of: finished_at,
                collector_version: kb4_rules::COLLECTOR_VERSION,
                started_at,
                finished_at,
            },
            coverage: Coverage::interrupted(false, CoverageReason::SourceUnavailable),
        },
        Outcome::InsufficientEvidence,
        vec![
            obs(
                "people",
                "Active people",
                "The latest HR people roster from Rippling is incomplete, so active people cannot be judged.",
                kb4_rules::SOURCE,
                finished_at,
            ),
            obs(
                "account",
                "KnowBe4 account",
                "Account Northwind; subscription Diamond; 1 training campaigns observed (0 cancelled ignored).",
                kb4_rules::SOURCE,
                finished_at,
            ),
            obs(
                "roster",
                "People roster",
                "Read from Rippling on 6 Dec 2026, 11:00 UTC, not in full.",
                "Rippling people roster",
                finished_at,
            ),
        ],
        "KnowBe4 security awareness training completion could not be judged because KnowBe4 records or the HR people roster were incomplete or unidentifiable.".to_owned(),
    )
    .with_judged(serde_json::to_value(kb4_rules::JudgedInputs::default()).unwrap())
    .with_settings(settings);

    assert_origin_main_parity(
        "knowbe4 single-HR incomplete",
        &actual_incomplete,
        &expected_incomplete,
        kb4_rules::RULE,
        &[kb4_rules::JUDGE],
    );
}

// =============================================================================
// 2. 1Password (`onepassword-enrolment-and-leavers@2`)
// =============================================================================

#[test]
fn onepassword_single_hr_complete_and_incomplete_origin_main_parity() {
    let as_of = ts("2026-12-06T11:00:00Z");
    let window_from = ts("2026-08-08T12:00:00Z");
    let started_at = ts("2026-12-06T11:55:00Z");
    let finished_at = ts("2026-12-06T12:00:00Z");
    let settings = Settings::defaults(op_rules::PARAMETERS.parameters)
        .with(
            op_rules::LEAVER_GRACE_DAYS.key,
            TestParameterValue::Days { days: 1 },
        )
        .with(
            op_rules::APPROVED_UNMATCHED_ACCOUNTS.key,
            TestParameterValue::Names { names: Vec::new() },
        );

    let users = vec![
        op_rules::User {
            id: "usr-ada".to_owned(),
            email: "ada@northwind.example".to_owned(),
            display_name: Some("Ada Lovelace".to_owned()),
            state: op_rules::VaultState::Active,
            raw_state: Some("ACTIVE".to_owned()),
            create_time: None,
        },
        op_rules::User {
            id: "usr-ben".to_owned(),
            email: "ben@northwind.example".to_owned(),
            display_name: Some("Ben Park".to_owned()),
            state: op_rules::VaultState::Active,
            raw_state: Some("ACTIVE".to_owned()),
            create_time: None,
        },
    ];

    // Complete single-HR roster
    let complete_inputs = op_rules::Inputs {
        observed_at: finished_at,
        window_from,
        roster: Some(op_rules::RosterSnapshot {
            provider: Provider::Rippling,
            roster: single_hr_roster(
                as_of,
                true,
                vec![
                    single_hr_person(
                        "p-1",
                        hr_roster::Status::Active,
                        "ACTIVE",
                        Some(day("2026-01-15")),
                        None,
                        Some("ada@northwind.example"),
                    ),
                    single_hr_person(
                        "p-2",
                        hr_roster::Status::Leaver,
                        "TERMINATED",
                        Some(day("2025-01-10")),
                        Some(day("2026-12-01")),
                        Some("ben@northwind.example"),
                    ),
                ],
            ),
        }),
        hr_roster_conflicts: Vec::new(),
        token_scopes: Some(vec![
            "users.view".to_owned(),
            "audit-events.view".to_owned(),
        ]),
        users,
        users_error: None,
        audit_events: op_rules::AuditEventsSummary::default(),
        audit_events_error: None,
        missing_scopes: Vec::new(),
    };
    let complete_assessment = op_rules::assess(&complete_inputs, &settings);
    let actual_complete = op_rules::result(
        WORKSPACE,
        "acct-1p-1",
        "1Password Northwind",
        &complete_inputs,
        &complete_assessment,
        &settings,
        started_at,
    );

    let mut leavers_map = BTreeMap::new();
    leavers_map.insert(day("2026-12-01"), 1);
    let expected_complete = CheckResult::new(
        Collection {
            rule: op_rules::RULE,
            target: Target {
                id: "acct-1p-1".to_owned(),
                name: "1Password Northwind".to_owned(),
            },
            run: CollectionRun {
                requested_scope: vec![
                    "audit_events".to_owned(),
                    "hr_roster".to_owned(),
                    "users".to_owned(),
                ],
                window_from: Some(window_from),
                as_of: finished_at,
                collector_version: op_rules::COLLECTOR_VERSION,
                started_at,
                finished_at,
            },
            coverage: Coverage::complete(),
        },
        Outcome::Failed,
        vec![
            obs(
                "summary",
                "Workforce enrolment and leavers",
                "1 of 1 active people hold an ACTIVE 1Password vault account (0 missing or suspended); 0 of 1 leavers are suspended or absent (1 active past grace, 0 within grace); 0 unmatched 1Password accounts (0 unapproved active, 0 approved active, 0 awaiting approval); 0 undecided.",
                op_rules::SOURCE,
                finished_at,
            ),
            obs(
                "audit-events",
                "120-day MFA and sign-in audit events",
                "Scanned 0 audit events over the last 120 days: 0 sign-in events, 0 MFA events (0 account MFA disable events). No vault item contents or secrets were read or stored.",
                op_rules::SOURCE,
                finished_at,
            ),
            obs(
                "roster",
                "People roster",
                "Read from Rippling on 6 Dec 2026, 11:00 UTC: 2 people, 1 of them recorded as having left.",
                "Rippling people roster",
                finished_at,
            ),
            obs(
                "person-p-1",
                "Person ada@northwind.example",
                "HR status Active; matched 1Password user usr-ada (ACTIVE). Active person holds an ACTIVE 1Password vault account. 120-day events: 0 sign-ins (0 MFA successes, 0 failed MFA; last sign-in: none in last 120 days; last MFA sign-in: none in last 120 days), 0 MFA events (last: none at none in last 120 days).",
                "1Password API, HR person p-1",
                finished_at,
            ),
            obs(
                "who-left-0-p-2",
                "Person ben@northwind.example",
                "HR status Leaver; matched 1Password user usr-ben (ACTIVE). Leaver left on 1 Dec 2026 and still holds an ACTIVE 1Password account past the 1-day grace period. 120-day events: 0 sign-ins (0 MFA successes, 0 failed MFA; last sign-in: none in last 120 days; last MFA sign-in: none in last 120 days), 0 MFA events (last: none at none in last 120 days).",
                "1Password API, HR person p-2",
                finished_at,
            ),
        ],
        "1Password workforce enrolment of 1 active people, suspension of 1 leavers, and 0 unmatched accounts with 120-day MFA and sign-in audit event metadata.".to_owned(),
    )
    .with_judged(
        serde_json::to_value(op_rules::JudgedInputsV2 {
            judged: true,
            active_enrolled: 1,
            leaver_within_grace_or_active: leavers_map,
            ..op_rules::JudgedInputsV2::default()
        })
        .unwrap(),
    )
    .with_settings(settings.clone());

    assert_origin_main_parity(
        "1Password single-HR complete",
        &actual_complete,
        &expected_complete,
        op_rules::RULE,
        &[op_rules::JUDGE],
    );

    // Incomplete single-HR roster
    let incomplete_inputs = op_rules::Inputs {
        roster: Some(op_rules::RosterSnapshot {
            provider: Provider::Rippling,
            roster: single_hr_roster(as_of, false, Vec::new()),
        }),
        ..complete_inputs
    };
    let incomplete_assessment = op_rules::assess(&incomplete_inputs, &settings);
    let actual_incomplete = op_rules::result(
        WORKSPACE,
        "acct-1p-1",
        "1Password Northwind",
        &incomplete_inputs,
        &incomplete_assessment,
        &settings,
        started_at,
    );

    let expected_incomplete = CheckResult::new(
        Collection {
            rule: op_rules::RULE,
            target: Target {
                id: "acct-1p-1".to_owned(),
                name: "1Password Northwind".to_owned(),
            },
            run: CollectionRun {
                requested_scope: vec![
                    "audit_events".to_owned(),
                    "hr_roster".to_owned(),
                    "users".to_owned(),
                ],
                window_from: Some(window_from),
                as_of: finished_at,
                collector_version: op_rules::COLLECTOR_VERSION,
                started_at,
                finished_at,
            },
            coverage: Coverage::interrupted(false, CoverageReason::SourceUnavailable),
        },
        Outcome::InsufficientEvidence,
        vec![
            obs(
                "summary",
                "Workforce enrolment and leavers",
                "The latest HR people roster from Rippling is incomplete, so 1Password workforce enrolment and leaver suspension cannot be judged.",
                op_rules::SOURCE,
                finished_at,
            ),
            obs(
                "audit-events",
                "120-day MFA and sign-in audit events",
                "Scanned 0 audit events over the last 120 days: 0 sign-in events, 0 MFA events (0 account MFA disable events). No vault item contents or secrets were read or stored.",
                op_rules::SOURCE,
                finished_at,
            ),
            obs(
                "roster",
                "People roster",
                "Read from Rippling on 6 Dec 2026, 11:00 UTC, not in full.",
                "Rippling people roster",
                finished_at,
            ),
            obs(
                "evidence-gap-roster",
                "Evidence gap",
                "The latest people roster, read from Rippling on 6 Dec 2026, 11:00 UTC, was not read in full, so it lists nobody. Run Rippling again once it can read the whole roster, and run this check again.",
                "Open Compliance people roster",
                finished_at,
            ),
        ],
        "1Password workforce enrolment and leaver suspension could not be judged because the 1Password listings or HR people roster was incomplete.".to_owned(),
    )
    .with_judged(serde_json::to_value(op_rules::JudgedInputsV2::default()).unwrap())
    .with_settings(settings);

    assert_origin_main_parity(
        "1Password single-HR incomplete",
        &actual_incomplete,
        &expected_incomplete,
        op_rules::RULE,
        &[op_rules::JUDGE],
    );
}

// =============================================================================
// 4. Render (`render-leavers-removed` and `render-members-linked-to-people`)
// =============================================================================

#[test]
fn render_single_hr_complete_and_incomplete_origin_main_parity() {
    let as_of = ts("2026-12-06T11:00:00Z");
    let started_at = ts("2026-12-06T11:55:00Z");
    let finished_at = ts("2026-12-06T12:00:00Z");
    let leavers_rule = catalog_rule(render_rules::CATALOG, "render-leavers-removed");
    let members_rule = catalog_rule(render_rules::CATALOG, "render-members-linked-to-people");
    let target = Target {
        id: "tea-nw-1".to_owned(),
        name: "Render Northwind".to_owned(),
    };

    let base_inputs = |roster: hr_roster::Roster| -> render_rules::Inputs {
        let mut inputs: render_rules::Inputs =
            serde_json::from_value(json!({ "observedAt": finished_at })).unwrap();
        inputs.plan = render_rules::Plan::Enterprise;
        inputs.parameters = render_rules::Parameters {
            leaver_grace_days: Some(1),
            approved_external_emails: Some(Vec::new()),
            ..render_rules::Parameters::default()
        };
        inputs.hr_roster = Some(roster);
        inputs.hr_roster_provider = Some(Provider::Rippling);
        inputs.owner = Some(render_rules::Owner {
            id: "tea-nw-1".to_owned(),
            name: "Northwind".to_owned(),
            email: None,
            owner_type: "team".to_owned(),
            two_factor_auth_enabled: Some(true),
            ip_allow_list: None,
        });
        inputs.members = vec![
            render_rules::TeamMember {
                user_id: "usr-ada".to_owned(),
                name: "Ada Lovelace".to_owned(),
                email: "ada@northwind.example".to_owned(),
                workspace_role: "admin".to_owned(),
                status: Some("active".to_owned()),
                mfa_enabled: Some(true),
            },
            render_rules::TeamMember {
                user_id: "usr-cleo".to_owned(),
                name: "Cleo Patra".to_owned(),
                email: "cleo@northwind.example".to_owned(),
                workspace_role: "developer".to_owned(),
                status: Some("active".to_owned()),
                mfa_enabled: Some(true),
            },
        ];
        inputs
    };

    // Complete single-HR roster
    let complete = base_inputs(single_hr_roster(
        as_of,
        true,
        vec![
            single_hr_person(
                "p-ada",
                hr_roster::Status::Active,
                "ACTIVE",
                Some(day("2026-01-15")),
                None,
                Some("ada@northwind.example"),
            ),
            single_hr_person(
                "p-ben",
                hr_roster::Status::Leaver,
                "TERMINATED",
                Some(day("2025-01-10")),
                Some(day("2026-12-01")),
                Some("ben@northwind.example"),
            ),
            single_hr_person(
                "p-cleo",
                hr_roster::Status::Leaver,
                "TERMINATED",
                Some(day("2025-02-10")),
                Some(day("2026-12-01")),
                Some("cleo@northwind.example"),
            ),
        ],
    ));
    let complete_results = render_rules::evaluate_all_for_test(&complete, started_at, finished_at);
    let actual_leavers = complete_results
        .iter()
        .find(|r| r.collection().rule.id == leavers_rule.id)
        .unwrap();
    let actual_members = complete_results
        .iter()
        .find(|r| r.collection().rule.id == members_rule.id)
        .unwrap();

    let render_collection = |rule: RuleIdentity, coverage: Coverage| Collection {
        rule,
        target: target.clone(),
        run: CollectionRun {
            requested_scope: vec!["tea-nw-1".to_owned()],
            window_from: None,
            as_of: finished_at,
            collector_version: "render-collector@1",
            started_at,
            finished_at,
        },
        coverage,
    };

    let expected_leavers = CheckResult::new(
        render_collection(leavers_rule, Coverage::complete()),
        Outcome::Failed,
        vec![
            obs(
                "who-left-3-p-ben",
                "Leaver removed",
                "ben@northwind.example has no Render workspace membership (NoAccount).",
                "Rippling people roster",
                finished_at,
            ),
            obs(
                "who-left-0-p-cleo",
                "Leaver still active after grace",
                "cleo@northwind.example left on 2026-12-01 and remains active in Render (usr-cleo, developer) past 1 grace days (ActiveAfterGrace).",
                "Render GET /v1/owners/{ownerId}/members",
                finished_at,
            ),
            obs(
                "summary",
                "Leaver summary",
                "Checked 2 HR leavers from Rippling (grace 1d): 1 removed/inactive, 1 active past grace, 0 not due, 0 undecided.",
                "Rippling people roster and Render GET /v1/owners/{ownerId}/members",
                finished_at,
            ),
        ],
        "Checked 2 HR leavers against Render workspace Northwind (1 active past grace, 0 undecided)."
            .to_owned(),
    );
    assert_origin_main_parity(
        "render-leavers-removed single-HR complete",
        actual_leavers,
        &expected_leavers,
        leavers_rule,
        &[],
    );

    let expected_members = CheckResult::new(
        render_collection(members_rule, Coverage::complete()),
        Outcome::Failed,
        vec![
            obs(
                "member-usr-ada",
                "Matched to active HR person",
                "Ada Lovelace (ada@northwind.example) matches an active HR roster person.",
                "Render GET /v1/owners/{ownerId}/members",
                finished_at,
            ),
            obs(
                "member-usr-cleo",
                "Unmatched Render member",
                "Cleo Patra (cleo@northwind.example, developer) matched no active HR roster person and is not in approvedExternalEmails.",
                "Render GET /v1/owners/{ownerId}/members",
                finished_at,
            ),
            obs(
                "summary",
                "Member roster linkage summary",
                "Checked 2 active members in Northwind: 1 matched or approved external, 1 unmatched, 0 unknown status.",
                "Render GET /v1/owners/{ownerId}/members",
                finished_at,
            ),
        ],
        "Checked 2 active Render members in Northwind against HR roster (1 unmatched).".to_owned(),
    );
    assert_origin_main_parity(
        "render-members-linked-to-people single-HR complete",
        actual_members,
        &expected_members,
        members_rule,
        &[],
    );

    // Incomplete single-HR roster
    let incomplete = base_inputs(single_hr_roster(as_of, false, Vec::new()));
    let incomplete_results =
        render_rules::evaluate_all_for_test(&incomplete, started_at, finished_at);
    let actual_leavers_inc = incomplete_results
        .iter()
        .find(|r| r.collection().rule.id == leavers_rule.id)
        .unwrap();
    let actual_members_inc = incomplete_results
        .iter()
        .find(|r| r.collection().rule.id == members_rule.id)
        .unwrap();

    let expected_leavers_inc = CheckResult::new(
        render_collection(
            leavers_rule,
            Coverage::interrupted(false, CoverageReason::SourceUnavailable),
        ),
        Outcome::InsufficientEvidence,
        vec![obs(
            "hr-roster-gap",
            "Evidence gap",
            "The latest HR people roster from Rippling was read only in part.",
            "Open Compliance HR roster",
            finished_at,
        )],
        "No complete HR roster is available to judge Render leavers in Northwind.".to_owned(),
    );
    assert_origin_main_parity(
        "render-leavers-removed single-HR incomplete",
        actual_leavers_inc,
        &expected_leavers_inc,
        leavers_rule,
        &[],
    );

    let expected_members_inc = CheckResult::new(
        render_collection(
            members_rule,
            Coverage::interrupted(false, CoverageReason::SourceUnavailable),
        ),
        Outcome::InsufficientEvidence,
        vec![obs(
            "hr-roster-gap",
            "Evidence gap",
            "No complete HR people roster is available in hr_rosters.",
            "Open Compliance HR roster",
            finished_at,
        )],
        "No complete HR roster is available to match members in Northwind.".to_owned(),
    );
    assert_origin_main_parity(
        "render-members-linked-to-people single-HR incomplete",
        actual_members_inc,
        &expected_members_inc,
        members_rule,
        &[],
    );
}

// =============================================================================
// 5. Supabase (`supabase-org-leavers-removed`)
// =============================================================================

#[test]
fn supabase_single_hr_complete_and_incomplete_origin_main_parity() {
    let as_of = ts("2026-12-06T11:00:00Z");
    let started_at = ts("2026-12-06T11:55:00Z");
    let finished_at = ts("2026-12-06T12:00:00Z");
    let settings = Settings::defaults(supabase_rules::LEAVERS_PARAMETERS.parameters).with(
        supabase_rules::LEAVER_GRACE_DAYS.key,
        TestParameterValue::Days { days: 1 },
    );

    let base_inputs = |roster: hr_roster::Roster| supabase_rules::Inputs {
        target: "northwind-org".to_owned(),
        started_at,
        observed_at: finished_at,
        missing_permissions: Vec::new(),
        organization: Some(supabase_rules::Organization {
            id: Some("org-1".to_owned()),
            slug: "northwind-org".to_owned(),
            name: Some("Northwind".to_owned()),
            plan: Some("enterprise".to_owned()),
        }),
        organization_error: None,
        members: vec![
            supabase_rules::OrgMember {
                id: "m-ada".to_owned(),
                username: Some("ada".to_owned()),
                primary_email: Some("ada@northwind.example".to_owned()),
                mfa_enabled: Some(true),
                is_sso_user: Some(true),
                roles: Vec::new(),
            },
            supabase_rules::OrgMember {
                id: "m-cleo".to_owned(),
                username: Some("cleo".to_owned()),
                primary_email: Some("cleo@northwind.example".to_owned()),
                mfa_enabled: Some(true),
                is_sso_user: Some(false),
                roles: Vec::new(),
            },
        ],
        members_error: None,
        projects: Vec::new(),
        projects_error: None,
        project_snapshots: BTreeMap::new(),
        hr_roster: Some(supabase_rules::HrRosterSnapshot {
            provider: Provider::Rippling,
            roster,
        }),
        hr_roster_conflicts: Vec::new(),
        leaver_settings: settings.all().to_vec(),
        storage_settings: Vec::new(),
    };

    let sb_collection = |coverage: Coverage| Collection {
        rule: supabase_rules::ORG_LEAVERS_REMOVED,
        target: Target {
            id: "northwind-org".to_owned(),
            name: "Supabase Northwind (northwind-org)".to_owned(),
        },
        run: CollectionRun {
            requested_scope: vec!["northwind-org".to_owned()],
            window_from: None,
            as_of: finished_at,
            collector_version: "supabase-collector@1",
            started_at,
            finished_at,
        },
        coverage,
    };

    // Complete single-HR roster (includes NoWorkEmail to pin zero `(Rippling)` suffix)
    let complete = base_inputs(single_hr_roster(
        as_of,
        true,
        vec![
            single_hr_person(
                "p-ada",
                hr_roster::Status::Active,
                "ACTIVE",
                Some(day("2026-01-15")),
                None,
                Some("ada@northwind.example"),
            ),
            single_hr_person(
                "p-ben",
                hr_roster::Status::Leaver,
                "TERMINATED",
                Some(day("2025-01-10")),
                Some(day("2026-12-01")),
                Some("ben@northwind.example"),
            ),
            single_hr_person(
                "p-cleo",
                hr_roster::Status::Leaver,
                "TERMINATED",
                Some(day("2025-02-10")),
                Some(day("2026-12-01")),
                Some("cleo@northwind.example"),
            ),
            single_hr_person(
                "p-no-email",
                hr_roster::Status::Leaver,
                "TERMINATED",
                Some(day("2025-03-10")),
                Some(day("2026-12-01")),
                None,
            ),
        ],
    ));
    let actual_complete = supabase_rules::evaluate_all(WORKSPACE, &complete)
        .into_iter()
        .find(|r| r.collection().rule.id == supabase_rules::ORG_LEAVERS_REMOVED.id)
        .unwrap();

    let expected_complete = CheckResult::new(
        sb_collection(Coverage::complete()),
        Outcome::Failed,
        vec![
            obs(
                "roster",
                "People roster",
                "Read from Rippling on 6 Dec 2026, 11:00 UTC: 4 people, 3 recorded as having left.",
                "Rippling people roster",
                finished_at,
            ),
            obs(
                "summary",
                "People who left",
                "2 of 3 people who left were judged. Removed: 1. Still member after grace days: 1. Not due yet: 0. Undecided: 1.",
                "Supabase Management API and the Rippling people roster",
                finished_at,
            ),
            obs(
                "who-left-0-p-cleo",
                "Still a Supabase member",
                "cleo@northwind.example left on 2026-12-01. Supabase account m-cleo still matches this email past the 1 grace days.",
                "Rippling person p-cleo; Supabase Management API, members m-cleo",
                finished_at,
            ),
            obs(
                "who-left-1-p-no-email",
                "Undecided",
                "HR person p-no-email has no work email, so Supabase membership cannot be matched.",
                "Rippling person p-no-email",
                finished_at,
            ),
            obs(
                "who-left-3-p-ben",
                "Removed",
                "ben@northwind.example has no remaining Supabase organization membership.",
                "Rippling person p-ben",
                finished_at,
            ),
        ],
        "Supabase organization membership of the 3 people who left, from the Rippling roster, in Supabase organization northwind-org.".to_owned(),
    )
    .with_judged(json!({
        "passed": 1,
        "undecided": 1,
        "stillActive": { "2026-12-01": 1 }
    }))
    .with_settings(settings.clone());

    assert_origin_main_parity(
        "supabase single-HR complete",
        &actual_complete,
        &expected_complete,
        supabase_rules::ORG_LEAVERS_REMOVED,
        &supabase_rules::JUDGES,
    );

    // Incomplete single-HR roster
    let incomplete = base_inputs(single_hr_roster(as_of, false, Vec::new()));
    let actual_incomplete = supabase_rules::evaluate_all(WORKSPACE, &incomplete)
        .into_iter()
        .find(|r| r.collection().rule.id == supabase_rules::ORG_LEAVERS_REMOVED.id)
        .unwrap();

    let expected_incomplete = CheckResult::new(
        sb_collection(Coverage::interrupted(
            false,
            CoverageReason::SourceUnavailable,
        )),
        Outcome::InsufficientEvidence,
        vec![
            obs(
                "gap-roster",
                "Evidence gap",
                "The latest people roster from Rippling was not read in full, so no leavers can be judged.",
                "Open Compliance people roster",
                finished_at,
            ),
            obs(
                "roster",
                "People roster",
                "Read from Rippling on 6 Dec 2026, 11:00 UTC, not in full.",
                "Rippling people roster",
                finished_at,
            ),
        ],
        "Removed membership of departed personnel could not be judged for Supabase organization northwind-org.".to_owned(),
    )
    .with_judged(json!({
        "passed": 0,
        "undecided": 0,
        "stillActive": {}
    }))
    .with_settings(settings);

    assert_origin_main_parity(
        "supabase single-HR incomplete",
        &actual_incomplete,
        &expected_incomplete,
        supabase_rules::ORG_LEAVERS_REMOVED,
        &supabase_rules::JUDGES,
    );
}

// =============================================================================
// 6. GitHub (`github.accounts-linked-to-current-people`)
// =============================================================================

#[test]
fn github_single_hr_complete_and_incomplete_origin_main_parity() {
    let as_of = ts("2026-12-06T11:00:00Z");
    let started_at = ts("2026-12-06T11:55:00Z");
    let finished_at = ts("2026-12-06T12:00:00Z");
    let target = Target {
        id: "northwind".to_owned(),
        name: "northwind".to_owned(),
    };
    let settings = Settings::defaults(gh_linked::PARAMETERS.parameters)
        .with(
            gh_linked::ACCOUNT_LINKS.key,
            TestParameterValue::Names {
                names: vec![
                    "ada-gh:ada@northwind.example".to_owned(),
                    "ben-gh:ben@northwind.example".to_owned(),
                ],
            },
        )
        .with(
            gh_linked::APPROVED_SERVICE_ACCOUNTS.key,
            TestParameterValue::Names { names: Vec::new() },
        )
        .with(
            gh_linked::LEAVER_GRACE_DAYS.key,
            TestParameterValue::Days { days: 1 },
        );
    let accounts = gh_linked::OrganizationAccountsFacts {
        members: Ok(vec![
            GhAccount {
                id: 1,
                login: "ada-gh".to_owned(),
            },
            GhAccount {
                id: 2,
                login: "ben-gh".to_owned(),
            },
        ]),
        outside_collaborators: Ok(Vec::new()),
        invitations: Ok(Vec::new()),
    };

    let gh_collection = |coverage: Coverage| Collection {
        rule: GH_LINKED_RULE,
        target: target.clone(),
        run: CollectionRun {
            requested_scope: vec!["northwind".to_owned()],
            window_from: None,
            as_of: finished_at,
            collector_version: "github-settings-collector@1",
            started_at,
            finished_at,
        },
        coverage,
    };

    // Complete single-HR roster
    let complete_recorded = hr_roster::Recorded {
        provider: Provider::Rippling,
        roster: single_hr_roster(
            as_of,
            true,
            vec![
                single_hr_person(
                    "p-1",
                    hr_roster::Status::Active,
                    "ACTIVE",
                    Some(day("2026-01-15")),
                    None,
                    Some("ada@northwind.example"),
                ),
                single_hr_person(
                    "p-2",
                    hr_roster::Status::Leaver,
                    "TERMINATED",
                    Some(day("2025-01-10")),
                    Some(day("2026-12-01")),
                    Some("ben@northwind.example"),
                ),
            ],
        ),
    };
    let actual_complete = gh_linked::result(
        WORKSPACE,
        target.clone(),
        &accounts,
        Some(&complete_recorded),
        &settings,
        started_at,
        finished_at,
    );

    let expected_complete = CheckResult::new(
        gh_collection(Coverage::complete()),
        Outcome::Failed,
        vec![
            obs(
                "roster",
                "People roster",
                "Read from Rippling on 6 Dec 2026, 11:00 UTC: 2 people (1 current, 1 recorded as having left).",
                "GitHub REST API, northwind",
                finished_at,
            ),
            obs(
                "accounts-summary",
                "Organization accounts",
                "2 accounts read (2 members, 0 outside collaborators, 0 pending invitations). Current people: 1. Approved service accounts: 0. Leavers within grace: 0. Failing: 1. Undecided: 0.",
                "GitHub REST API, northwind",
                finished_at,
            ),
            obs(
                "account-0-member-2",
                "Member belongs to a leaver",
                "ben-gh (ID 2, member) is matched to Rippling person p-2 (ben@northwind.example), who left on 2026-12-01 (5 days ago, past the 1 grace days).",
                "GitHub REST API, northwind",
                finished_at,
            ),
            obs(
                "account-4-member-1",
                "Member linked to current person",
                "ada-gh (ID 1, member) is matched to Rippling person p-1 (ada@northwind.example).",
                "GitHub REST API, northwind",
                finished_at,
            ),
        ],
        format!("{} on {}.", GH_LINKED_RULE.title, target.name),
    )
    .with_judged(json!({
        "sourcesComplete": true,
        "emailCurrent": 0,
        "emailUnmatched": 0,
        "emailLeavers": {},
        "emailUndecided": 0,
        "linkedLogins": [
            {
                "login": "ada-gh",
                "email": "ada@northwind.example",
                "roster": { "status": "current" },
                "count": 1
            },
            {
                "login": "ben-gh",
                "email": "ben@northwind.example",
                "roster": { "status": "leaver", "end_date": "2026-12-01" },
                "count": 1
            }
        ],
        "dualInvitations": [],
        "unlinkedLogins": [],
        "conflictingLogins": []
    }))
    .with_settings(settings.clone());

    assert_origin_main_parity(
        "github single-HR complete",
        &actual_complete,
        &expected_complete,
        GH_LINKED_RULE,
        &[gh_linked::JUDGE],
    );

    // Incomplete single-HR roster
    let incomplete_recorded = hr_roster::Recorded {
        provider: Provider::Rippling,
        roster: single_hr_roster(as_of, false, Vec::new()),
    };
    let actual_incomplete = gh_linked::result(
        WORKSPACE,
        target.clone(),
        &accounts,
        Some(&incomplete_recorded),
        &settings,
        started_at,
        finished_at,
    );

    let expected_incomplete = CheckResult::new(
        gh_collection(Coverage::interrupted(
            false,
            CoverageReason::SourceUnavailable,
        )),
        Outcome::InsufficientEvidence,
        vec![
            obs(
                "evidence-gap-roster",
                "Evidence gap",
                "The latest people roster, read from Rippling on 6 Dec 2026, 11:00 UTC, was not read in full, so accounts cannot be judged. Run Rippling again once it can read the whole roster, and run this check again.",
                "GitHub REST API, northwind",
                finished_at,
            ),
            obs(
                "roster",
                "People roster",
                "Read from Rippling on 6 Dec 2026, 11:00 UTC, not in full.",
                "GitHub REST API, northwind",
                finished_at,
            ),
        ],
        format!("{} on {}.", GH_LINKED_RULE.title, target.name),
    )
    .with_judged(json!({
        "sourcesComplete": false,
        "emailCurrent": 0,
        "emailUnmatched": 0,
        "emailLeavers": {},
        "emailUndecided": 0,
        "linkedLogins": [],
        "dualInvitations": [],
        "unlinkedLogins": [],
        "conflictingLogins": []
    }))
    .with_settings(settings);

    assert_origin_main_parity(
        "github single-HR incomplete",
        &actual_incomplete,
        &expected_incomplete,
        GH_LINKED_RULE,
        &[gh_linked::JUDGE],
    );
}

// =============================================================================
// 7. Cloudflare (`cloudflare-leavers-removed`)
// =============================================================================

#[test]
fn cloudflare_single_hr_complete_and_incomplete_origin_main_parity() {
    let as_of = ts("2026-12-06T11:00:00Z");
    let started_at = ts("2026-12-06T11:55:00Z");
    let finished_at = ts("2026-12-06T12:00:00Z");
    let leaver_settings = Settings::defaults(&[cf_rules::LEAVER_GRACE_DAYS]).with(
        cf_rules::LEAVER_GRACE_DAYS.key,
        TestParameterValue::Days { days: 1 },
    );
    let mut rule_settings = cf_rules::RuleSettings::defaults();
    rule_settings.leavers_removed = leaver_settings.all().to_vec();

    let base_inputs = |roster: hr_roster::Roster| cf_rules::Inputs {
        account_id: "cf-acct-1".to_owned(),
        started_at,
        observed_at: finished_at,
        audit_window_since: ts("2026-12-05T12:00:00Z"),
        audit_window_before: finished_at,
        settings: rule_settings.clone(),
        roster: Some(cf_rules::StoredRoster {
            provider: Provider::Rippling,
            roster,
        }),
        hr_roster_conflicts: Vec::new(),
        account: Some(cf_rules::Account {
            id: "cf-acct-1".to_owned(),
            name: Some("Northwind".to_owned()),
            account_type: Some("enterprise".to_owned()),
            enforce_twofactor: Some(true),
        }),
        account_error: None,
        members: vec![
            cf_rules::Member {
                id: "cfm-ada".to_owned(),
                status: "accepted".to_owned(),
                email: Some("ada@northwind.example".to_owned()),
                user_id: Some("u-ada".to_owned()),
                user_email: Some("ada@northwind.example".to_owned()),
                two_factor_enabled: Some(true),
                roles: Vec::new(),
                policies: Vec::new(),
            },
            cf_rules::Member {
                id: "cfm-cleo".to_owned(),
                status: "accepted".to_owned(),
                email: Some("cleo@northwind.example".to_owned()),
                user_id: Some("u-cleo".to_owned()),
                user_email: Some("cleo@northwind.example".to_owned()),
                two_factor_enabled: Some(true),
                roles: Vec::new(),
                policies: Vec::new(),
            },
        ],
        members_error: None,
        user_groups: Vec::new(),
        user_groups_error: None,
        group_members: Vec::new(),
        audit_logs: None,
        audit_logs_error: None,
        zones: Vec::new(),
        zones_error: None,
        account_waf_checked: false,
        account_waf_ruleset: None,
        account_waf_error: None,
    };

    let cf_collection = |coverage: Coverage| Collection {
        rule: cf_rules::LEAVERS_REMOVED,
        target: Target {
            id: "cf-acct-1".to_owned(),
            name: "Cloudflare Northwind".to_owned(),
        },
        run: CollectionRun {
            requested_scope: vec![
                "account:cf-acct-1:members".to_owned(),
                "hr_roster".to_owned(),
            ],
            window_from: None,
            as_of: finished_at,
            collector_version: cf_rules::COLLECTOR_VERSION,
            started_at,
            finished_at,
        },
        coverage,
    };

    // Complete single-HR roster
    let complete = base_inputs(single_hr_roster(
        as_of,
        true,
        vec![
            single_hr_person(
                "p-ada",
                hr_roster::Status::Active,
                "ACTIVE",
                Some(day("2026-01-15")),
                None,
                Some("ada@northwind.example"),
            ),
            single_hr_person(
                "p-ben",
                hr_roster::Status::Leaver,
                "TERMINATED",
                Some(day("2025-01-10")),
                Some(day("2026-12-01")),
                Some("ben@northwind.example"),
            ),
            single_hr_person(
                "p-cleo",
                hr_roster::Status::Leaver,
                "TERMINATED",
                Some(day("2025-02-10")),
                Some(day("2026-12-01")),
                Some("cleo@northwind.example"),
            ),
        ],
    ));
    let actual_complete = cf_rules::results(WORKSPACE, &complete)
        .into_iter()
        .find(|r| r.collection().rule.id == cf_rules::LEAVERS_REMOVED.id)
        .unwrap();

    let expected_complete = CheckResult::new(
        cf_collection(Coverage::complete()),
        Outcome::Failed,
        vec![
            obs(
                "roster",
                "People roster",
                "Read from Rippling on 6 Dec 2026, 11:00 UTC: 3 people, 2 recorded as having left.",
                "Rippling people roster",
                finished_at,
            ),
            obs(
                "summary",
                "People who left",
                "2 of 2 people who left were judged. Removed: 1. Still on Cloudflare after grace days: 1. Not due yet: 0. Undecided: 0.",
                format!("{} and the Rippling people roster", cf_rules::SOURCE),
                finished_at,
            ),
            obs(
                "who-left-0-p-cleo",
                "Membership still present",
                "cleo@northwind.example left on 1 Dec 2026. Cloudflare membership (status accepted) is still present 5 days after the end date, past 1 grace days.",
                format!("Rippling person p-cleo; {}, member cfm-cleo", cf_rules::SOURCE),
                finished_at,
            ),
            obs(
                "who-left-3-p-ben",
                "No membership",
                "ben@northwind.example left on 1 Dec 2026. No Cloudflare account membership matches this email.",
                "Rippling person p-ben",
                finished_at,
            ),
        ],
        "Cloudflare account memberships of the 2 people who left from the Rippling roster."
            .to_owned(),
    )
    .with_judged(json!({
        "passed": 1,
        "undecided": 0,
        "stillMember": { "2026-12-01": 1 }
    }))
    .with_settings(leaver_settings.clone());

    assert_origin_main_parity(
        "cloudflare single-HR complete",
        &actual_complete,
        &expected_complete,
        cf_rules::LEAVERS_REMOVED,
        &cf_rules::JUDGES,
    );

    // Incomplete single-HR roster
    let incomplete = base_inputs(single_hr_roster(as_of, false, Vec::new()));
    let actual_incomplete = cf_rules::results(WORKSPACE, &incomplete)
        .into_iter()
        .find(|r| r.collection().rule.id == cf_rules::LEAVERS_REMOVED.id)
        .unwrap();

    let expected_incomplete = CheckResult::new(
        cf_collection(Coverage::interrupted(
            false,
            CoverageReason::SourceUnavailable,
        )),
        Outcome::InsufficientEvidence,
        vec![
            obs(
                "evidence-gap-roster",
                "Evidence gap",
                "The latest people roster, read from Rippling on 6 Dec 2026, 11:00 UTC, was not read in full. Run Rippling again once it can read the whole roster, and run this check again.",
                "Open Compliance people roster",
                finished_at,
            ),
            obs(
                "roster",
                "People roster",
                "Read from Rippling on 6 Dec 2026, 11:00 UTC, not in full.",
                "Rippling people roster",
                finished_at,
            ),
        ],
        "Could not judge Cloudflare memberships of departed personnel for account cf-acct-1: no complete HR roster.".to_owned(),
    )
    .with_judged(json!({
        "passed": 0,
        "undecided": 0,
        "stillMember": {}
    }))
    .with_settings(leaver_settings);

    assert_origin_main_parity(
        "cloudflare single-HR incomplete",
        &actual_incomplete,
        &expected_incomplete,
        cf_rules::LEAVERS_REMOVED,
        &cf_rules::JUDGES,
    );
}

// =============================================================================
// 8. Netlify (`netlify-leavers-removed`)
// =============================================================================

#[test]
fn netlify_single_hr_complete_and_incomplete_origin_main_parity() {
    let as_of = ts("2026-12-06T11:00:00Z");
    let started_at = ts("2026-12-06T11:55:00Z");
    let finished_at = ts("2026-12-06T12:00:00Z");
    let leaver_settings = Settings::defaults(netlify_rules::LEAVERS_PARAMETERS.parameters).with(
        netlify_rules::LEAVER_GRACE_DAYS.key,
        TestParameterValue::Days { days: 1 },
    );
    let mut settings_map = BTreeMap::new();
    settings_map.insert(
        netlify_rules::LEAVERS_REMOVED.id.to_owned(),
        leaver_settings.all().to_vec(),
    );

    let base_inputs = |roster: hr_roster::Roster| netlify_rules::Inputs {
        account_slug: "northwind-team".to_owned(),
        observed_at: finished_at,
        settings: settings_map.clone(),
        account: Some(netlify_rules::Account {
            id: "nl-1".to_owned(),
            slug: "northwind-team".to_owned(),
            name: Some("Northwind Team".to_owned()),
            account_type: Some("Enterprise".to_owned()),
            type_name: Some("Enterprise".to_owned()),
            type_slug: Some("enterprise".to_owned()),
            type_id: Some("ent".to_owned()),
            owner_ids: vec!["nm-ada".to_owned()],
            roles_allowed: vec!["Owner".to_owned(), "Developer".to_owned()],
        }),
        account_error: None,
        current_user: None,
        current_user_error: None,
        members: vec![
            netlify_rules::Member {
                id: "nm-ada".to_owned(),
                full_name: Some("Ada Lovelace".to_owned()),
                email: Some("ada@northwind.example".to_owned()),
                team_role: Some("Owner".to_owned()),
            },
            netlify_rules::Member {
                id: "nm-cleo".to_owned(),
                full_name: Some("Cleo Patra".to_owned()),
                email: Some("cleo@northwind.example".to_owned()),
                team_role: Some("Developer".to_owned()),
            },
        ],
        members_error: None,
        hr_roster: Some(netlify_rules::HrRosterInput {
            provider: Provider::Rippling,
            roster,
        }),
        hr_roster_conflicts: Vec::new(),
        audit_events: Vec::new(),
        audit_error: None,
        sites: Vec::new(),
        sites_error: None,
        site_certificates: BTreeMap::new(),
        team_env: Vec::new(),
        team_scan_overrides: netlify_rules::ScanOverrides::default(),
        team_env_error: None,
        site_env: BTreeMap::new(),
        site_databases: BTreeMap::new(),
    };

    let nl_collection = |coverage: Coverage| Collection {
        rule: netlify_rules::LEAVERS_REMOVED,
        target: Target {
            id: "northwind-team".to_owned(),
            name: "Northwind Team".to_owned(),
        },
        run: CollectionRun {
            requested_scope: vec![
                "accounts".to_owned(),
                "hr_roster".to_owned(),
                "members".to_owned(),
            ],
            window_from: None,
            as_of: finished_at,
            collector_version: "netlify-collector@1",
            started_at,
            finished_at,
        },
        coverage,
    };

    // Complete single-HR roster
    let complete = base_inputs(single_hr_roster(
        as_of,
        true,
        vec![
            single_hr_person(
                "p-ada",
                hr_roster::Status::Active,
                "ACTIVE",
                Some(day("2026-01-15")),
                None,
                Some("ada@northwind.example"),
            ),
            single_hr_person(
                "p-ben",
                hr_roster::Status::Leaver,
                "TERMINATED",
                Some(day("2025-01-10")),
                Some(day("2026-12-01")),
                Some("ben@northwind.example"),
            ),
            single_hr_person(
                "p-cleo",
                hr_roster::Status::Leaver,
                "TERMINATED",
                Some(day("2025-02-10")),
                Some(day("2026-12-01")),
                Some("cleo@northwind.example"),
            ),
        ],
    ));
    let actual_complete = netlify_rules::results(WORKSPACE, &complete, started_at)
        .into_iter()
        .find(|r| r.collection().rule.id == netlify_rules::LEAVERS_REMOVED.id)
        .unwrap();

    let expected_complete = CheckResult::new(
        nl_collection(Coverage::complete()),
        Outcome::Failed,
        vec![
            obs(
                "roster",
                "People roster",
                "Read from Rippling on 6 Dec 2026, 11:00 UTC: 3 people, 2 recorded as having left.",
                "Rippling people roster",
                finished_at,
            ),
            obs(
                "summary",
                "People who left",
                "2 of 2 people who left were judged. Removed: 1. Still a Netlify member after grace days: 1. Not due yet: 0. Undecided: 0.",
                "Netlify REST API and the Rippling people roster",
                finished_at,
            ),
            obs(
                "who-left-0-p-cleo",
                "Member still present",
                "cleo@northwind.example left on 1 Dec 2026. Still a Netlify member (Developer) 5 days after the end date, past the 1 grace days.",
                "Rippling person p-cleo; Netlify REST API, member(s) nm-cleo",
                finished_at,
            ),
            obs(
                "who-left-3-p-ben",
                "Removed",
                "ben@northwind.example left on 1 Dec 2026. No Netlify team member has this email.",
                "Rippling person p-ben",
                finished_at,
            ),
        ],
        "Netlify team membership of the 2 people who left, from the Rippling roster, in team northwind-team.".to_owned(),
    )
    .with_judged(json!({
        "readable": true,
        "passed": 1,
        "undecided": 0,
        "stillActive": { "2026-12-01": 1 }
    }))
    .with_settings(leaver_settings.clone());

    assert_origin_main_parity(
        "netlify single-HR complete",
        &actual_complete,
        &expected_complete,
        netlify_rules::LEAVERS_REMOVED,
        &netlify_rules::JUDGES,
    );

    // Incomplete single-HR roster
    let incomplete = base_inputs(single_hr_roster(as_of, false, Vec::new()));
    let actual_incomplete = netlify_rules::results(WORKSPACE, &incomplete, started_at)
        .into_iter()
        .find(|r| r.collection().rule.id == netlify_rules::LEAVERS_REMOVED.id)
        .unwrap();

    let expected_incomplete = CheckResult::new(
        nl_collection(Coverage::interrupted(
            false,
            CoverageReason::SourceUnavailable,
        )),
        Outcome::InsufficientEvidence,
        vec![
            obs(
                "evidence-gap-roster",
                "Evidence gap",
                "The latest people roster from Rippling on 6 Dec 2026, 11:00 UTC was not read in full, so it lists nobody. Run Rippling again once it reads the complete roster.",
                "Open Compliance people roster",
                finished_at,
            ),
            obs(
                "roster",
                "People roster",
                "Read from Rippling on 6 Dec 2026, 11:00 UTC, not in full.",
                "Rippling people roster",
                finished_at,
            ),
        ],
        "Leaver removal could not be judged for Netlify team northwind-team: no complete HR roster is available.".to_owned(),
    )
    .with_judged(json!({
        "readable": false,
        "passed": 0,
        "undecided": 0,
        "stillActive": {}
    }))
    .with_settings(leaver_settings);

    assert_origin_main_parity(
        "netlify single-HR incomplete",
        &actual_incomplete,
        &expected_incomplete,
        netlify_rules::LEAVERS_REMOVED,
        &netlify_rules::JUDGES,
    );
}

// =============================================================================
// 9. Vercel (`vercel-leavers-removed`)
// =============================================================================

#[test]
fn vercel_single_hr_complete_and_incomplete_origin_main_parity() {
    let as_of = ts("2026-12-06T11:00:00Z");
    let started_at = ts("2026-12-06T11:55:00Z");
    let finished_at = ts("2026-12-06T12:00:00Z");
    let mut rule_settings = vercel_rules::RuleSettings::defaults();
    rule_settings.leavers = rule_settings.leavers.with(
        vercel_rules::LEAVER_GRACE_DAYS.key,
        TestParameterValue::Days { days: 1 },
    );

    let base_inputs = |roster: hr_roster::Roster| vercel_rules::Inputs {
        team_id: "team_northwind".to_owned(),
        observed_at: finished_at,
        settings: rule_settings.recorded(),
        hr_roster: Some(vercel_rules::RosterSnapshot {
            provider: Provider::Rippling,
            roster,
        }),
        hr_roster_conflicts: Vec::new(),
        team: Some(vercel_rules::TeamInfo {
            id: "team_northwind".to_owned(),
            slug: Some("northwind".to_owned()),
            name: Some("Northwind".to_owned()),
            plan: Some("enterprise".to_owned()),
            limited: Some(false),
            saml: None,
            has_default_deployment_protection: true,
            disjunctive_production_secret_policy: None,
            sensitive_environment_variable_policy: None,
        }),
        team_error: None,
        members: vec![
            vercel_rules::TeamMember {
                uid: "uid-ada".to_owned(),
                email: Some("ada@northwind.example".to_owned()),
                username: Some("ada".to_owned()),
                name: Some("Ada Lovelace".to_owned()),
                role: "OWNER".to_owned(),
                confirmed: true,
                membership_source: None,
            },
            vercel_rules::TeamMember {
                uid: "uid-cleo".to_owned(),
                email: Some("cleo@northwind.example".to_owned()),
                username: Some("cleo".to_owned()),
                name: Some("Cleo Patra".to_owned()),
                role: "MEMBER".to_owned(),
                confirmed: true,
                membership_source: None,
            },
        ],
        email_invites: Vec::new(),
        members_error: None,
        drains: Vec::new(),
        drains_error: None,
        projects: Vec::new(),
        projects_error: None,
        firewalls: Vec::new(),
        project_domains: Vec::new(),
        certs: Vec::new(),
        certs_error: None,
        project_envs: Vec::new(),
        shared_envs: Vec::new(),
        shared_envs_error: None,
    };

    let vercel_collection = |coverage: Coverage| Collection {
        rule: vercel_rules::LEAVERS_REMOVED,
        target: Target {
            id: "team_northwind".to_owned(),
            name: "Vercel Northwind".to_owned(),
        },
        run: CollectionRun {
            requested_scope: vec![
                "hr-roster".to_owned(),
                "team-members".to_owned(),
                "team:team_northwind".to_owned(),
            ],
            window_from: None,
            as_of: finished_at,
            collector_version: vercel_rules::COLLECTOR_VERSION,
            started_at,
            finished_at,
        },
        coverage,
    };

    // Complete single-HR roster
    let complete = base_inputs(single_hr_roster(
        as_of,
        true,
        vec![
            single_hr_person(
                "p-ada",
                hr_roster::Status::Active,
                "ACTIVE",
                Some(day("2026-01-15")),
                None,
                Some("ada@northwind.example"),
            ),
            single_hr_person(
                "p-ben",
                hr_roster::Status::Leaver,
                "TERMINATED",
                Some(day("2025-01-10")),
                Some(day("2026-12-01")),
                Some("ben@northwind.example"),
            ),
            single_hr_person(
                "p-cleo",
                hr_roster::Status::Leaver,
                "TERMINATED",
                Some(day("2025-02-10")),
                Some(day("2026-12-01")),
                Some("cleo@northwind.example"),
            ),
        ],
    ));
    let actual_complete =
        vercel_rules::evaluate_all(WORKSPACE, &complete, &rule_settings, started_at)
            .into_iter()
            .find(|r| r.collection().rule.id == vercel_rules::LEAVERS_REMOVED.id)
            .unwrap();

    let expected_complete = CheckResult::new(
        vercel_collection(Coverage::complete()),
        Outcome::Failed,
        vec![
            obs(
                "roster",
                "People roster",
                "Read from Rippling on 6 Dec 2026, 11:00 UTC: 3 people, 2 recorded as having left.",
                "Rippling people roster",
                finished_at,
            ),
            obs(
                "summary",
                "People who left",
                "Removed: 1. Still present after grace: 1. Not due yet: 0. Undecided: 0.",
                format!("{} and Rippling people roster", vercel_rules::SOURCE),
                finished_at,
            ),
            obs(
                "who-left-0-p-cleo",
                "Still has Vercel access",
                "cleo@northwind.example left on 1 Dec 2026. Vercel member member:uid-cleo (role MEMBER) remains active past the 1 grace days.",
                "Rippling person p-cleo",
                finished_at,
            ),
            obs(
                "who-left-3-p-ben",
                "Removed",
                "ben@northwind.example left on 1 Dec 2026. No Vercel team membership or unexpired invite found.",
                "Rippling person p-ben",
                finished_at,
            ),
        ],
        "Removal of people who left from Vercel team team_northwind.".to_owned(),
    )
    .with_judged(json!({
        "readable": true,
        "passed": 1,
        "undecided": 0,
        "stillActive": { "2026-12-01": 1 }
    }))
    .with_settings(rule_settings.leavers.clone());

    assert_origin_main_parity(
        "vercel single-HR complete",
        &actual_complete,
        &expected_complete,
        vercel_rules::LEAVERS_REMOVED,
        &vercel_rules::JUDGES,
    );

    // Incomplete single-HR roster
    let incomplete = base_inputs(single_hr_roster(as_of, false, Vec::new()));
    let actual_incomplete =
        vercel_rules::evaluate_all(WORKSPACE, &incomplete, &rule_settings, started_at)
            .into_iter()
            .find(|r| r.collection().rule.id == vercel_rules::LEAVERS_REMOVED.id)
            .unwrap();

    let expected_incomplete = CheckResult::new(
        vercel_collection(Coverage::interrupted(
            false,
            CoverageReason::SourceUnavailable,
        )),
        Outcome::InsufficientEvidence,
        vec![obs(
            "evidence-gap-roster",
            "Evidence gap",
            "The latest people roster from Rippling on 6 Dec 2026, 11:00 UTC was not read in full. Run the HR connector again and rerun Vercel checks.",
            "Open Compliance people roster",
            finished_at,
        )],
        "Removal of people who left from Vercel team team_northwind.".to_owned(),
    )
    .with_judged(json!({
        "readable": false,
        "passed": 0,
        "undecided": 0,
        "stillActive": {}
    }))
    .with_settings(rule_settings.leavers);

    assert_origin_main_parity(
        "vercel single-HR incomplete",
        &actual_incomplete,
        &expected_incomplete,
        vercel_rules::LEAVERS_REMOVED,
        &vercel_rules::JUDGES,
    );
}

// =============================================================================
// 10 (offline supplement). Azure DevOps `evaluate_users_linked` pure parity
// =============================================================================

#[test]
fn azure_devops_offline_single_hr_parity() {
    let settings = Settings::defaults(ado_rules::USERS_LINKED_PARAMS.parameters);

    let complete_judged = ado_rules::JudgedUsersLinked {
        entitlements_complete: true,
        reported_total: Some(2),
        listed_count: 2,
        active_count: 2,
        matched_current_count: 1,
        hr_source: Some("rippling".to_owned()),
        hr_roster_complete: true,
        hr_roster_empty: false,
        hr_conflicting_providers: Vec::new(),
        hr_roster_conflict_count: 0,
        hr_conflict_user_count: 0,
        leaver_count: 1,
        ambiguous_count: 0,
        other_status_count: 0,
        unmatched_users: Vec::new(),
        omitted_approved_service_count: 0,
        omitted_unmatched_failed_count: 0,
        omitted_unmatched_insufficient_count: 0,
    };
    let (outcome, unmatched, detail) =
        ado_rules::evaluate_users_linked(&complete_judged, &settings).expect("evaluates");
    assert_eq!(outcome, Outcome::Failed);
    assert!(unmatched.is_empty());
    assert_eq!(
        detail,
        "2 active Azure DevOps user(s) checked against HR roster: 1 failed, 0 undecided"
    );
    let judged_json = serde_json::to_value(&complete_judged).unwrap();
    assert!(judged_json.get("hrConflictingProviders").is_none());
    assert!(judged_json.get("hrRosterConflictCount").is_none());
    assert!(judged_json.get("hrConflictUserCount").is_none());

    let incomplete_judged = ado_rules::JudgedUsersLinked {
        matched_current_count: 0,
        hr_roster_complete: false,
        hr_roster_empty: true,
        leaver_count: 0,
        unmatched_users: vec![
            ado_rules::CompactUnmatchedUser {
                id: "u-1".to_owned(),
                descriptor: None,
                principal_name: Some("alice@northwind.example".to_owned()),
                mail_address: Some("alice@northwind.example".to_owned()),
            },
            ado_rules::CompactUnmatchedUser {
                id: "u-2".to_owned(),
                descriptor: None,
                principal_name: Some("bob@northwind.example".to_owned()),
                mail_address: Some("bob@northwind.example".to_owned()),
            },
        ],
        ..complete_judged
    };
    let (inc_outcome, inc_unmatched, inc_detail) =
        ado_rules::evaluate_users_linked(&incomplete_judged, &settings).expect("evaluates");
    assert_eq!(inc_outcome, Outcome::InsufficientEvidence);
    assert!(inc_unmatched.is_empty());
    assert_eq!(inc_detail, "latest HR people roster is incomplete or empty");
}

// =============================================================================
// 10 (DB-backed). Azure DevOps (`ado-users-linked-to-current-people`)
// =============================================================================

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn azure_devops_single_hr_complete_and_incomplete_origin_main_parity() {
    let pool = database().await;
    let as_of = ts("2026-12-06T11:00:00Z");
    let alice_id = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa";
    let bob_id = "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb";
    let settings = Settings::defaults(ado_rules::USERS_LINKED_PARAMS.parameters);

    let run_case = |workspace: String, roster: hr_roster::Roster| {
        let pool = pool.clone();
        async move {
            let dir = tempfile::tempdir().unwrap();
            let secret_file = dir.path().join("ado-pat");
            fs::write(&secret_file, "pat-single-hr-parity").unwrap();
            let cfg = AdoConfig::fixture_file(&workspace, AdoAuthKind::Pat, secret_file);
            let router = app(&pool, None).layer(Extension(cfg.clone()));
            let op = sign_in(&pool, &router, &workspace, "op-ado-parity", Role::Operator).await;

            {
                let mut conn = pool.acquire().await.unwrap();
                hr_roster::record(&mut conn, &workspace, Provider::Rippling, &roster)
                    .await
                    .unwrap();
            }

            let fake = FakeAdo::start().await;
            fake.set_path(
                "/northwind/_apis/projects",
                ScriptedResponse::ok_json(json!({ "value": [] })),
            );
            fake.set_path(
                "/northwind/_apis/audit/auditlog",
                ScriptedResponse::status_json(StatusCode::FORBIDDEN, json!({})),
            );
            fake.set_path(
                "/northwind/_apis/graph/groups",
                ScriptedResponse::ok_json(json!({ "value": [] })),
            );
            fake.set_path(
                "/northwind/_apis/userentitlements",
                ScriptedResponse::ok_json(json!({
                    "items": [
                        {
                            "id": alice_id,
                            "user": {
                                "principalName": "alice@northwind.example",
                                "mailAddress": "alice@northwind.example"
                            }
                        },
                        {
                            "id": bob_id,
                            "user": {
                                "principalName": "bob@northwind.example",
                                "mailAddress": "bob@northwind.example"
                            }
                        }
                    ],
                    "totalCount": 2
                })),
            );

            let (status, body) = post_json(
                &router,
                "/api/connectors/azure-devops/connect",
                &op,
                json!({
                    "organization": "northwind",
                    "apiBaseUrl": fake.origin.as_str()
                }),
            )
            .await;
            assert_eq!(status, StatusCode::OK, "{body}");

            let claim = {
                let mut conn = pool.acquire().await.unwrap();
                ado_store::claim_now(&mut conn, &workspace)
                    .await
                    .unwrap()
                    .unwrap()
            };
            azure_devops::run(
                &pool,
                &cfg,
                &claim,
                AdoTrigger::Manual,
                Some("op-ado-parity"),
            )
            .await
            .expect("ADO run succeeds");

            fetch_single_record(
                &pool,
                &workspace,
                ado_rules::USERS_LINKED_TO_CURRENT_PEOPLE.id,
            )
            .await
        }
    };

    let ado_collection = |started_at: DateTime<Utc>, finished_at: DateTime<Utc>| Collection {
        rule: ado_rules::USERS_LINKED_TO_CURRENT_PEOPLE,
        target: Target {
            id: "northwind".to_owned(),
            name: "northwind".to_owned(),
        },
        run: CollectionRun {
            requested_scope: vec!["northwind".to_owned()],
            window_from: None,
            as_of: finished_at,
            collector_version: ado_rules::COLLECTOR_VERSION,
            started_at,
            finished_at,
        },
        coverage: Coverage::complete(),
    };

    // Complete single-HR roster
    let ws_complete = unique_workspace("ws-ado-s1");
    let (check_id_complete, record_complete) = run_case(
        ws_complete.clone(),
        single_hr_roster(
            as_of,
            true,
            vec![
                single_hr_person(
                    "p-alice",
                    hr_roster::Status::Active,
                    "ACTIVE",
                    Some(day("2026-01-15")),
                    None,
                    Some("alice@northwind.example"),
                ),
                single_hr_person(
                    "p-bob",
                    hr_roster::Status::Leaver,
                    "TERMINATED",
                    Some(day("2025-01-10")),
                    Some(day("2026-12-01")),
                    Some("bob@northwind.example"),
                ),
            ],
        ),
    )
    .await;
    let (started_at, finished_at) = run_timestamps(&record_complete);
    let expected_complete = CheckResult::new(
        ado_collection(started_at, finished_at),
        Outcome::Failed,
        vec![
            obs(
                "users-linked-summary",
                "Users linked to current people",
                "2 active Azure DevOps user(s) checked against HR roster: 1 failed, 0 undecided",
                "Azure DevOps Services REST API, northwind",
                finished_at,
            ),
            obs(
                "user-finding-0",
                "bob@northwind.example",
                "active Azure DevOps user matches HR leaver (p-bob)",
                "Azure DevOps Services REST API, northwind",
                finished_at,
            ),
        ],
        format!(
            "{} on northwind.",
            ado_rules::USERS_LINKED_TO_CURRENT_PEOPLE.title
        ),
    )
    .with_settings(settings.clone())
    .with_blocking_settings([ado_rules::PARAM_APPROVED_SERVICE_IDENTITIES.key])
    .with_judged(
        serde_json::to_value(ado_rules::JudgedUsersLinked {
            entitlements_complete: true,
            reported_total: Some(2),
            listed_count: 2,
            active_count: 2,
            matched_current_count: 1,
            hr_source: Some("rippling".to_owned()),
            hr_roster_complete: true,
            hr_roster_empty: false,
            hr_conflicting_providers: Vec::new(),
            hr_roster_conflict_count: 0,
            hr_conflict_user_count: 0,
            leaver_count: 1,
            ambiguous_count: 0,
            other_status_count: 0,
            unmatched_users: Vec::new(),
            omitted_approved_service_count: 0,
            omitted_unmatched_failed_count: 0,
            omitted_unmatched_insufficient_count: 0,
        })
        .unwrap(),
    );
    assert_persisted_origin_main_parity(
        "azure-devops single-HR complete",
        &ws_complete,
        &check_id_complete,
        &record_complete,
        &expected_complete,
        ado_rules::USERS_LINKED_TO_CURRENT_PEOPLE,
        &ado_rules::JUDGES,
    );

    // Incomplete single-HR roster
    let ws_incomplete = unique_workspace("ws-ado-s2");
    let (check_id_inc, record_inc) = run_case(
        ws_incomplete.clone(),
        single_hr_roster(as_of, false, Vec::new()),
    )
    .await;
    let (started_at, finished_at) = run_timestamps(&record_inc);
    let expected_inc = CheckResult::new(
        ado_collection(started_at, finished_at),
        Outcome::InsufficientEvidence,
        vec![obs(
            "users-linked-summary",
            "Users linked to current people",
            "latest HR people roster is incomplete or empty",
            "Azure DevOps Services REST API, northwind",
            finished_at,
        )],
        format!(
            "{} on northwind.",
            ado_rules::USERS_LINKED_TO_CURRENT_PEOPLE.title
        ),
    )
    .with_settings(settings)
    .with_blocking_settings([ado_rules::PARAM_APPROVED_SERVICE_IDENTITIES.key])
    .with_judged(
        serde_json::to_value(ado_rules::JudgedUsersLinked {
            entitlements_complete: true,
            reported_total: Some(2),
            listed_count: 2,
            active_count: 2,
            matched_current_count: 0,
            hr_source: Some("rippling".to_owned()),
            hr_roster_complete: false,
            hr_roster_empty: true,
            hr_conflicting_providers: Vec::new(),
            hr_roster_conflict_count: 0,
            hr_conflict_user_count: 0,
            leaver_count: 0,
            ambiguous_count: 0,
            other_status_count: 0,
            unmatched_users: vec![
                ado_rules::CompactUnmatchedUser {
                    id: alice_id.to_owned(),
                    descriptor: None,
                    principal_name: Some("alice@northwind.example".to_owned()),
                    mail_address: Some("alice@northwind.example".to_owned()),
                },
                ado_rules::CompactUnmatchedUser {
                    id: bob_id.to_owned(),
                    descriptor: None,
                    principal_name: Some("bob@northwind.example".to_owned()),
                    mail_address: Some("bob@northwind.example".to_owned()),
                },
            ],
            omitted_approved_service_count: 0,
            omitted_unmatched_failed_count: 0,
            omitted_unmatched_insufficient_count: 0,
        })
        .unwrap(),
    );
    assert_persisted_origin_main_parity(
        "azure-devops single-HR incomplete",
        &ws_incomplete,
        &check_id_inc,
        &record_inc,
        &expected_inc,
        ado_rules::USERS_LINKED_TO_CURRENT_PEOPLE,
        &ado_rules::JUDGES,
    );
}

// =============================================================================
// 11 (DB-backed). Bitbucket (`bitbucket-accounts-linked-to-current-people`)
// =============================================================================

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn bitbucket_single_hr_complete_and_incomplete_origin_main_parity() {
    let pool = database().await;
    let as_of = ts("2026-12-06T11:00:00Z");
    let rule = catalog_rule(
        &bb_rules::CATALOG,
        "bitbucket-accounts-linked-to-current-people",
    );
    let params = bb_rules::PARAMETERS
        .iter()
        .find(|p| p.rule_id == rule.id)
        .expect("bitbucket accounts-linked parameters");
    let service_param = &params.parameters[0];
    let configured_settings = Settings::defaults(params.parameters).with(
        service_param.key,
        TestParameterValue::Names {
            names: vec![BB_BOT_EMAIL.to_owned()],
        },
    );

    let run_case = |workspace: String, roster: hr_roster::Roster| {
        let pool = pool.clone();
        async move {
            let dir = tempfile::tempdir().unwrap();
            let token_file = dir.path().join("bb-token");
            fs::write(&token_file, BB_TOKEN).unwrap();
            let cfg = BitbucketConfig::fixture(&workspace, token_file);
            let router = app(&pool, None).layer(Extension(cfg));
            let op = sign_in(&pool, &router, &workspace, "op-bb-parity", Role::Operator).await;

            {
                let mut conn = pool.acquire().await.unwrap();
                test_settings::change(
                    &mut conn,
                    &workspace,
                    rule.id,
                    service_param,
                    Change::Operator {
                        value: TestParameterValue::Names {
                            names: vec![BB_BOT_EMAIL.to_owned()],
                        },
                    },
                    "op-bb-parity",
                )
                .await
                .unwrap()
                .expect("approved_service_accounts saved");
                hr_roster::record(&mut conn, &workspace, Provider::Rippling, &roster)
                    .await
                    .unwrap();
            }

            let fake = FakeBitbucket::start().await;
            let (status, body) = post_json(
                &router,
                "/api/connectors/bitbucket/connect",
                &op,
                json!({
                    "bbWorkspace": BB_WORKSPACE,
                    "apiBaseUrl": fake.origin.as_str()
                }),
            )
            .await;
            assert_eq!(status, StatusCode::OK, "{body}");

            let (run_status, run_body) =
                post_empty(&router, "/api/connectors/bitbucket/runs", &op).await;
            assert_eq!(run_status, StatusCode::OK, "{run_body}");

            // Confirm offline RunReceipt::replay() matches persisted records too.
            let receipt_json: Value = sqlx::query_scalar(
                "SELECT receipt FROM bitbucket_runs WHERE workspace_id = $1 ORDER BY id DESC LIMIT 1",
            )
            .bind(&workspace)
            .fetch_one(&pool)
            .await
            .unwrap();
            let receipt: bb_rules::RunReceipt =
                serde_json::from_value(receipt_json).expect("decode Bitbucket RunReceipt");
            let (check_id, record) = fetch_single_record(&pool, &workspace, rule.id).await;
            let replayed = receipt.replay().expect("Bitbucket RunReceipt replays");
            assert!(
                replayed.iter().any(|v| v.check_id == check_id),
                "replayed Bitbucket receipt must reproduce persisted check_id {check_id}"
            );

            (check_id, record)
        }
    };

    let bb_collection = |started_at: DateTime<Utc>, finished_at: DateTime<Utc>| Collection {
        rule,
        target: Target {
            id: BB_WORKSPACE.to_owned(),
            name: "Northwind Engineering".to_owned(),
        },
        run: CollectionRun {
            requested_scope: vec![BB_WORKSPACE.to_owned()],
            window_from: None,
            as_of: finished_at,
            collector_version: "bitbucket-collector@1",
            started_at,
            finished_at,
        },
        coverage: Coverage::complete(),
    };

    // Complete single-HR roster: Ana active, Ben leaver, Bot approved service account
    let ws_complete = unique_workspace("ws-bb-s1");
    let (check_id_complete, record_complete) = run_case(
        ws_complete.clone(),
        single_hr_roster(
            as_of,
            true,
            vec![
                single_hr_person(
                    "p-ana",
                    hr_roster::Status::Active,
                    "ACTIVE",
                    Some(day("2026-01-15")),
                    None,
                    Some("ana@northwind.example"),
                ),
                single_hr_person(
                    "p-ben",
                    hr_roster::Status::Leaver,
                    "TERMINATED",
                    Some(day("2025-01-10")),
                    Some(day("2026-12-01")),
                    Some("ben@northwind.example"),
                ),
            ],
        ),
    )
    .await;
    let (started_at, finished_at) = run_timestamps(&record_complete);
    let expected_complete = CheckResult::new(
        bb_collection(started_at, finished_at),
        Outcome::Failed,
        vec![
            obs(
                "hr-roster-linkage",
                "HR people roster linkage",
                "Matched 3 workspace member(s) against complete HR roster from rippling (1 active, 1 approved service account(s), 1 leaver(s), 0 not started, 0 unmatched, 0 pending/unidentified/ambiguous/other).",
                "Open Compliance HR people roster",
                finished_at,
            ),
            obs(
                &format!("leaver-{}", BB_BEN_UUID.to_ascii_lowercase()),
                "Leaver account: Ben Park",
                format!("Bitbucket member Ben Park ({BB_BEN_UUID}) matches HR leaver p-ben."),
                "Bitbucket Cloud REST 2.0 workspaces/members",
                finished_at,
            ),
        ],
        "Bitbucket workspace northwind has accounts not belonging to current active people (1 leaver(s), 0 not started, 0 unmatched).".to_owned(),
    )
    .with_judged(json!({
        "hrRosterState": "ready",
        "hrProvider": "rippling",
        "membersComplete": true,
        "emailLookupComplete": true,
        "totalMembers": 3,
        "activeCount": 1,
        "serviceAccountCount": 1,
        "leaverCount": 1,
        "notStartedCount": 0,
        "unmatchedCount": 0,
        "unmatchedPendingSettingCount": 0,
        "noEmailCount": 0,
        "ambiguousCount": 0,
        "otherStatusCount": 0
    }))
    .with_settings(configured_settings.clone());
    assert_persisted_origin_main_parity(
        "bitbucket single-HR complete",
        &ws_complete,
        &check_id_complete,
        &record_complete,
        &expected_complete,
        rule,
        &bb_rules::JUDGES,
    );

    // Incomplete single-HR roster
    let ws_incomplete = unique_workspace("ws-bb-s2");
    let (check_id_inc, record_inc) = run_case(
        ws_incomplete.clone(),
        single_hr_roster(as_of, false, Vec::new()),
    )
    .await;
    let (started_at, finished_at) = run_timestamps(&record_inc);
    let expected_inc = CheckResult::new(
        bb_collection(started_at, finished_at),
        Outcome::InsufficientEvidence,
        vec![obs(
            "hr-roster-linkage",
            "HR people roster linkage",
            "Latest HR roster from rippling was not read in full; accounts cannot be judged against a partial roster.",
            "Open Compliance HR people roster",
            finished_at,
        )],
        "Latest HR roster from rippling was not read in full; accounts cannot be judged against a partial roster.".to_owned(),
    )
    .with_judged(json!({
        "hrRosterState": "incomplete",
        "hrProvider": "rippling",
        "membersComplete": true,
        "emailLookupComplete": true,
        "totalMembers": 3,
        "activeCount": 0,
        "serviceAccountCount": 0,
        "leaverCount": 0,
        "notStartedCount": 0,
        "unmatchedCount": 0,
        "unmatchedPendingSettingCount": 0,
        "noEmailCount": 0,
        "ambiguousCount": 0,
        "otherStatusCount": 0
    }))
    .with_settings(configured_settings);
    assert_persisted_origin_main_parity(
        "bitbucket single-HR incomplete",
        &ws_incomplete,
        &check_id_inc,
        &record_inc,
        &expected_inc,
        rule,
        &bb_rules::JUDGES,
    );
}

// =============================================================================
// 12 (DB-backed). Heroku (`heroku-leavers-removed`)
// =============================================================================

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn heroku_single_hr_complete_and_incomplete_origin_main_parity() {
    let pool = database().await;
    let as_of = ts("2026-12-06T11:00:00Z");
    let leaver_end = Utc::now().date_naive() - Days::new(10);
    let rule = catalog_rule(heroku_rules::CATALOG, "heroku-leavers-removed");

    let run_case = |workspace: String, roster: hr_roster::Roster| {
        let pool = pool.clone();
        async move {
            let fake = FakeHeroku::start_northwind().await;
            let dir = tempfile::tempdir().unwrap();
            let token_file = dir.path().join("heroku-token");
            fs::write(&token_file, format!("{HEROKU_TOKEN}\n")).unwrap();
            let cfg = HerokuConfig::fixture(&workspace, fake.origin.clone(), token_file);
            let router = app(&pool, None).layer(Extension(cfg));
            let op = sign_in(
                &pool,
                &router,
                &workspace,
                "op-heroku-parity",
                Role::Operator,
            )
            .await;

            {
                let mut conn = pool.acquire().await.unwrap();
                hr_roster::record(&mut conn, &workspace, Provider::Rippling, &roster)
                    .await
                    .unwrap();
            }

            let (connect_status, connect_body) = post_json(
                &router,
                "/api/connectors/heroku/connect",
                &op,
                json!({ "parameters": heroku_params() }),
            )
            .await;
            assert_eq!(connect_status, StatusCode::OK, "{connect_body}");

            let (run_status, run_body) =
                post_json(&router, "/api/connectors/heroku/runs", &op, json!({})).await;
            assert!(run_status.is_success(), "{run_status}: {run_body}");

            fetch_single_record(&pool, &workspace, rule.id).await
        }
    };

    let heroku_collection =
        |started_at: DateTime<Utc>, finished_at: DateTime<Utc>, coverage: Coverage| Collection {
            rule,
            target: Target {
                id: "acc-northwind-1".to_owned(),
                name: "Northwind Compliance".to_owned(),
            },
            run: CollectionRun {
                requested_scope: vec![
                    "apps".to_owned(),
                    "enterprise-accounts".to_owned(),
                    "hr-roster".to_owned(),
                    "invitations".to_owned(),
                    "teams".to_owned(),
                ],
                window_from: None,
                as_of: finished_at,
                collector_version: "heroku-collector@1",
                started_at,
                finished_at,
            },
            coverage,
        };

    // Complete passing single-HR roster with individual evidence of removal.
    let ws_pass = unique_workspace("ws-hk-s1");
    let (check_id_pass, record_pass) = run_case(
        ws_pass.clone(),
        single_hr_roster(
            as_of,
            true,
            vec![single_hr_person(
                "p-cleo",
                hr_roster::Status::Leaver,
                "TERMINATED",
                Some(day("2025-01-10")),
                Some(leaver_end),
                Some("cleo@northwind.example"),
            )],
        ),
    )
    .await;
    let (started_at, finished_at) = run_timestamps(&record_pass);
    let expected_pass = CheckResult::new(
        heroku_collection(started_at, finished_at, Coverage::complete()),
        Outcome::Passed,
        vec![
            obs(
                "summary",
                "Heroku leavers summary",
                "HR roster (Rippling): 1 removed, 0 active past grace, 0 within grace/not yet due, 0 undecided.",
                "Heroku Platform API v3 and HR roster",
                finished_at,
            ),
            obs(
                "who-left-3-p-cleo",
                "Leaver removed",
                "cleo@northwind.example (from Rippling) has no remaining Heroku access.",
                "Rippling person p-cleo",
                finished_at,
            ),
        ],
        "Evaluated HR leaver removal across Heroku surfaces (0 still active).".to_owned(),
    );
    assert_persisted_origin_main_parity(
        "heroku single-HR complete passing",
        &ws_pass,
        &check_id_pass,
        &record_pass,
        &expected_pass,
        rule,
        &[],
    );

    // Complete failing single-HR roster (Ana still active on team + enterprise account, Cleo removed)
    let ws_fail = unique_workspace("ws-hk-s2");
    let (check_id_fail, record_fail) = run_case(
        ws_fail.clone(),
        single_hr_roster(
            as_of,
            true,
            vec![
                single_hr_person(
                    "p-cleo",
                    hr_roster::Status::Leaver,
                    "TERMINATED",
                    Some(day("2025-01-10")),
                    Some(leaver_end),
                    Some("cleo@northwind.example"),
                ),
                single_hr_person(
                    "p-ana",
                    hr_roster::Status::Leaver,
                    "TERMINATED",
                    Some(day("2025-01-10")),
                    Some(leaver_end),
                    Some("ana@northwind.example"),
                ),
            ],
        ),
    )
    .await;
    let (started_at, finished_at) = run_timestamps(&record_fail);
    let expected_fail = CheckResult::new(
        heroku_collection(started_at, finished_at, Coverage::complete()),
        Outcome::Failed,
        vec![
            obs(
                "summary",
                "Heroku leavers summary",
                "HR roster (Rippling): 1 removed, 1 active past grace, 0 within grace/not yet due, 0 undecided.",
                "Heroku Platform API v3 and HR roster",
                finished_at,
            ),
            obs(
                "who-left-0-p-ana",
                "Leaver retains Heroku access",
                format!(
                    "ana@northwind.example left on {leaver_end} (past 1-day grace window) and still appears on Heroku: Team northwind-prod member (role admin); Enterprise Account northwind-enterprise member (view, manage)."
                ),
                "Heroku Platform API v3 and HR roster",
                finished_at,
            ),
            obs(
                "who-left-3-p-cleo",
                "Leaver removed",
                "cleo@northwind.example (from Rippling) has no remaining Heroku access.",
                "Rippling person p-cleo",
                finished_at,
            ),
        ],
        "Evaluated HR leaver removal across Heroku surfaces (1 still active).".to_owned(),
    );
    assert_persisted_origin_main_parity(
        "heroku single-HR complete failing",
        &ws_fail,
        &check_id_fail,
        &record_fail,
        &expected_fail,
        rule,
        &[],
    );

    // Incomplete single-HR roster
    let ws_inc = unique_workspace("ws-hk-s3");
    let (check_id_inc, record_inc) =
        run_case(ws_inc.clone(), single_hr_roster(as_of, false, Vec::new())).await;
    let (started_at, finished_at) = run_timestamps(&record_inc);
    let expected_inc = CheckResult::new(
        heroku_collection(
            started_at,
            finished_at,
            Coverage::interrupted(false, CoverageReason::SourceUnavailable),
        ),
        Outcome::InsufficientEvidence,
        vec![obs(
            "evidence-gap-hr-roster",
            "Missing complete HR roster",
            "The latest people roster from Rippling (6 Dec 2026, 11:00 UTC) was not read in full, so no leaver can be judged.",
            "Open Compliance HR people roster",
            finished_at,
        )],
        "Cannot evaluate Heroku leaver removal without a complete workspace HR roster.".to_owned(),
    );
    assert_persisted_origin_main_parity(
        "heroku single-HR incomplete",
        &ws_inc,
        &check_id_inc,
        &record_inc,
        &expected_inc,
        rule,
        &[],
    );
}

// =============================================================================
// 13 (DB-backed). MongoDB Atlas (`mongodb-atlas-leavers-removed`)
// =============================================================================

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn mongodb_atlas_single_hr_complete_and_incomplete_origin_main_parity() {
    let pool = database().await;
    let as_of = ts("2026-12-06T11:00:00Z");
    let leaver_end = Utc::now().date_naive() - Days::new(10);
    let rule = catalog_rule(atlas_rules::CATALOG, "mongodb-atlas-leavers-removed");

    let run_case = |workspace: String, roster: hr_roster::Roster| {
        let pool = pool.clone();
        async move {
            let fake = FakeMongodbAtlas::start().await;
            let dir = tempfile::tempdir().unwrap();
            let secret_path = dir.path().join("atlas-secret");
            fs::write(&secret_path, format!("{ATLAS_CLIENT_SECRET}\n")).unwrap();
            let cfg = AtlasConfig::fixture(
                &workspace,
                fake.origin.clone(),
                Some(ATLAS_ORG_ID),
                Some(ATLAS_CLIENT_ID),
                secret_path,
            );
            let router = app(&pool, None).layer(Extension(cfg));
            let op = sign_in(
                &pool,
                &router,
                &workspace,
                "op-atlas-parity",
                Role::Operator,
            )
            .await;

            {
                let mut conn = pool.acquire().await.unwrap();
                hr_roster::record(&mut conn, &workspace, Provider::Rippling, &roster)
                    .await
                    .unwrap();
            }

            let (connect_status, connect_body) = post_json(
                &router,
                "/api/connectors/mongodb-atlas/connect",
                &op,
                json!({
                    "orgId": ATLAS_ORG_ID,
                    "clientId": ATLAS_CLIENT_ID,
                    "parameters": atlas_params()
                }),
            )
            .await;
            assert_eq!(connect_status, StatusCode::OK, "{connect_body}");

            let (run_status, run_body) = post_json(
                &router,
                "/api/connectors/mongodb-atlas/runs",
                &op,
                json!({}),
            )
            .await;
            assert!(run_status.is_success(), "{run_status}: {run_body}");

            // Confirm offline Receipt::replay() reproduces the exact leaver assessment too.
            let receipt_json: Value = sqlx::query_scalar(
                "SELECT receipt FROM mongodb_atlas_runs WHERE workspace_id = $1 ORDER BY id DESC LIMIT 1",
            )
            .bind(&workspace)
            .fetch_one(&pool)
            .await
            .unwrap();
            let receipt: atlas_rules::Receipt =
                serde_json::from_value(receipt_json).expect("decode MongoDB Atlas Receipt");
            let replayed = receipt.replay();
            assert_eq!(replayed.assessments, receipt.assessments);

            fetch_single_record(&pool, &workspace, rule.id).await
        }
    };

    let atlas_collection =
        |started_at: DateTime<Utc>, finished_at: DateTime<Utc>, coverage: Coverage| Collection {
            rule,
            target: Target {
                id: ATLAS_ORG_ID.to_owned(),
                name: format!("MongoDB Atlas {ATLAS_ORG_NAME}"),
            },
            run: CollectionRun {
                requested_scope: vec![ATLAS_ORG_ID.to_owned()],
                window_from: None,
                as_of: finished_at,
                collector_version: "mongodb-atlas-collector@1",
                started_at,
                finished_at,
            },
            coverage,
        };

    // Complete single-HR roster
    let ws_complete = unique_workspace("ws-atlas-s1");
    let (check_id_complete, record_complete) = run_case(
        ws_complete.clone(),
        single_hr_roster(
            as_of,
            true,
            vec![
                single_hr_person(
                    "p-cleo",
                    hr_roster::Status::Leaver,
                    "TERMINATED",
                    Some(day("2025-01-10")),
                    Some(leaver_end),
                    Some("cleo@northwind.example"),
                ),
                single_hr_person(
                    "p-eng",
                    hr_roster::Status::Leaver,
                    "TERMINATED",
                    Some(day("2025-01-10")),
                    Some(leaver_end),
                    Some("engineer@northwind.example"),
                ),
            ],
        ),
    )
    .await;
    let (started_at, finished_at) = run_timestamps(&record_complete);
    let expected_complete = CheckResult::new(
        atlas_collection(started_at, finished_at, Coverage::complete()),
        Outcome::Failed,
        vec![
            obs(
                "who-left-3-p-cleo",
                "Leaver standing: NoAccount",
                format!(
                    "HR leaver p-cleo (cleo@northwind.example, end_date={:?}, source=Rippling): no matching Atlas account.",
                    Some(leaver_end)
                ),
                "MongoDB Atlas Administration API v2",
                finished_at,
            ),
            obs(
                "who-left-0-p-eng",
                "Leaver standing: ActiveAfterGrace",
                format!(
                    "HR leaver p-eng (engineer@northwind.example, end_date={:?}, source=Rippling): Atlas org user usr-dev-1 (status ACTIVE, roles [\"ORG_MEMBER\"]).",
                    Some(leaver_end)
                ),
                "MongoDB Atlas Administration API v2",
                finished_at,
            ),
            obs(
                "summary",
                "Leaver offboarding summary",
                "Checked leavers with grace=1d (checkDatabaseUsers=true): 1 removed, 0 within grace, 1 active past grace, 0 undecided.",
                "MongoDB Atlas Administration API v2",
                finished_at,
            ),
        ],
        "1 departed person(s) still hold MongoDB Atlas access past the 1-day grace period."
            .to_owned(),
    );
    assert_persisted_origin_main_parity(
        "mongodb-atlas single-HR complete",
        &ws_complete,
        &check_id_complete,
        &record_complete,
        &expected_complete,
        rule,
        &[],
    );

    // Incomplete single-HR roster
    let ws_inc = unique_workspace("ws-atlas-s2");
    let (check_id_inc, record_inc) =
        run_case(ws_inc.clone(), single_hr_roster(as_of, false, Vec::new())).await;
    let (started_at, finished_at) = run_timestamps(&record_inc);
    let expected_inc = CheckResult::new(
        atlas_collection(
            started_at,
            finished_at,
            Coverage::interrupted(true, CoverageReason::PaginationGap),
        ),
        Outcome::InsufficientEvidence,
        vec![obs(
            "gap-hr-roster-incomplete",
            "Incomplete HR roster",
            "The latest HR people roster was not read in full, so leaver offboarding cannot be certified.",
            "Open Compliance HR roster",
            finished_at,
        )],
        "Leaver removal could not be judged because the HR roster is incomplete.".to_owned(),
    );
    assert_persisted_origin_main_parity(
        "mongodb-atlas single-HR incomplete",
        &ws_inc,
        &check_id_inc,
        &record_inc,
        &expected_inc,
        rule,
        &[],
    );
}
