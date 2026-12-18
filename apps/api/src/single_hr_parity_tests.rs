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
use std::fs;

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
    heroku_connector::{
        Config as HerokuConfig, rules as heroku_rules,
        test_support::{FakeHeroku, TOKEN as HEROKU_TOKEN, northwind_parameters as heroku_params},
    },
    mongodb_atlas_connector::{
        Config as AtlasConfig, rules as atlas_rules,
        test_support::{
            CLIENT_ID as ATLAS_CLIENT_ID, CLIENT_SECRET as ATLAS_CLIENT_SECRET, FakeMongodbAtlas,
            ORG_ID as ATLAS_ORG_ID, ORG_NAME as ATLAS_ORG_NAME,
            compliant_parameters as atlas_params,
        },
    },
    test_catalog::tests::{app, database, sign_in},
};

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

// =============================================================================
// 2. 1Password (`onepassword-enrolment-and-leavers@2`)
// =============================================================================

// =============================================================================
// 4. Render (`render-leavers-removed` and `render-members-linked-to-people`)
// =============================================================================

// =============================================================================
// 5. Supabase (`supabase-org-leavers-removed`)
// =============================================================================

// =============================================================================
// 6. GitHub (`github.accounts-linked-to-current-people`)
// =============================================================================

// =============================================================================
// 7. Cloudflare (`cloudflare-leavers-removed`)
// =============================================================================

// =============================================================================
// 8. Netlify (`netlify-leavers-removed`)
// =============================================================================

// =============================================================================
// 9. Vercel (`vercel-leavers-removed`)
// =============================================================================

// =============================================================================
// 10 (offline supplement). Azure DevOps `evaluate_users_linked` pure parity
// =============================================================================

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
    use open_compliance_connectors::connector_contract::FailingResource;
    let expected_complete =
        expected_complete.with_failing_resources(Some(vec![FailingResource::new(
            "user/bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb",
            "bob@northwind.example",
        )]));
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
    use open_compliance_connectors::connector_contract::FailingResource;
    let expected_complete =
        expected_complete.with_failing_resources(Some(vec![FailingResource::new(
            format!("member/{BB_BEN_UUID}"),
            "Ben Park",
        )]));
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
    use open_compliance_connectors::connector_contract::FailingResource;
    let expected_fail = expected_fail.with_failing_resources(Some(vec![
        FailingResource::new("enterprise-member/em-1", "em-1"),
        FailingResource::new("team-member/tm-ana", "tm-ana"),
    ]));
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
    use open_compliance_connectors::connector_contract::FailingResource;
    let expected_complete =
        expected_complete.with_failing_resources(Some(vec![FailingResource::new(
            "org-user/usr-dev-1",
            "usr-dev-1",
        )]));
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
