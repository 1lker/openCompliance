//! People-joins router and database integration tests (`IAN-222` & `IAN-558`):
//! end-to-end synthetic multi-HR roster + screening CSV + training CSV -> run -> pin to
//! `background-checks` & `awareness-training` -> portable export & offline replay, failure
//! boundaries (disconnected HR, empty training, unparseable upload without leaking cells or
//! clobbering prior import, incomplete KnowBe4 snapshot), permission boundaries (401/403 across
//! every role & non-admin preset), cross-workspace 404 byte-identical isolation, malformed ID 400,
//! and setup-note verification.

use std::path::Path;

use axum::{
    Router,
    body::{Body, to_bytes},
    http::{Method, Request, StatusCode, header},
};
use chrono::{Duration, Utc};
use open_compliance_connectors::{
    hr_roster::{self, Person, PersonScreening, Roster, Status},
    training_roster::{self, TrainingSnapshot},
};
use serde_json::{Value, json};
use sqlx::PgPool;
use tower::ServiceExt;

use super::{
    COLLECTED, SCREENING_IMPORTED, SETUP_NOTE, TRAINING_IMPORTED,
    rules::{
        ACCEPTED_OUTCOMES, BACKGROUND_CHECK_BEFORE_START, EXEMPT_ROLES_OR_COUNTRIES, LOOKBACK_DAYS,
        MATCH_KEY, MAX_UNMATCHED_RECORDS, RECURRENCE_DAYS, Receipt, SELECTED_TRAINING_CONTENT,
        START_DATE_TOLERANCE_DAYS, TRAINING_COMPLETED_ANNUALLY, TRAINING_COMPLETED_ON_HIRE,
        TRAINING_DUE_DAYS,
    },
};
use crate::{
    access::{self, Role},
    capabilities::Preset,
    connector_contract::{Outcome as ContractOutcome, Provider, portable},
    control_register::starter_controls::library,
    test_catalog::{
        replay_judges, replayable_rules,
        tests::{app, get, post},
    },
};

const DATABASE: &str = "OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL";
const ROUTER_ORIGIN: &str = "http://127.0.0.1:3000";

async fn pool() -> PgPool {
    crate::test_support::connect_and_migrate_env(DATABASE).await
}

async fn sign_in_with_presets(
    pool: &PgPool,
    deployment: &Router,
    workspace: &str,
    member: &str,
    role: Role,
    presets: &[Preset],
) -> String {
    let code = crate::members::codes::issue_code(pool, workspace, member, role, None)
        .await
        .unwrap();
    if !presets.is_empty() {
        sqlx::query(
            "UPDATE workspace_members SET presets = $3 WHERE workspace_id = $1 AND member_id = $2",
        )
        .bind(workspace)
        .bind(member)
        .bind(presets)
        .execute(pool)
        .await
        .unwrap();
    }
    let response = deployment
        .clone()
        .oneshot(
            Request::post("/api/session")
                .header(header::ORIGIN, ROUTER_ORIGIN)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(json!({ "code": code }).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::NO_CONTENT);
    response.headers()[header::SET_COOKIE]
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_owned()
}

async fn put_json(
    deployment: &Router,
    path: &str,
    cookie: &str,
    body: Value,
) -> (StatusCode, Value) {
    let response = deployment
        .clone()
        .oneshot(
            Request::put(path)
                .header(header::COOKIE, cookie)
                .header(header::ORIGIN, ROUTER_ORIGIN)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    let status = response.status();
    let bytes = to_bytes(response.into_body(), 1024 * 1024).await.unwrap();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

async fn raw_request(
    deployment: &Router,
    method: Method,
    path: &str,
    cookie: Option<&str>,
    origin: Option<&str>,
    content_type: Option<&str>,
    body: Body,
) -> (StatusCode, Vec<u8>) {
    let mut builder = Request::builder().method(method).uri(path);
    if let Some(cookie) = cookie {
        builder = builder.header(header::COOKIE, cookie);
    }
    if let Some(origin) = origin {
        builder = builder.header(header::ORIGIN, origin);
    }
    if let Some(content_type) = content_type {
        builder = builder.header(header::CONTENT_TYPE, content_type);
    }
    let response = deployment
        .clone()
        .oneshot(builder.body(body).unwrap())
        .await
        .unwrap();
    let status = response.status();
    let bytes = to_bytes(response.into_body(), 1024 * 1024)
        .await
        .unwrap()
        .to_vec();
    (status, bytes)
}

async fn activate_iso_27001(deployment: &Router, cookie: &str, workspace: &str, member: &str) {
    let (status, body) = post(
        deployment,
        "/api/framework-packs/shipped/iso-iec-27001/2022/activation",
        cookie,
        json!({
            "workspaceId": workspace,
            "memberId": member,
            "requestId": "activate-iso-27001",
            "active": true,
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
}

async fn export_check(
    deployment: &Router,
    cookie: &str,
    workspace: &str,
    check_id: &str,
) -> (Vec<u8>, String) {
    let response = deployment
        .clone()
        .oneshot(
            Request::post(format!("/api/checks/{check_id}/connector-record"))
                .header(header::COOKIE, cookie)
                .header(header::ORIGIN, ROUTER_ORIGIN)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(json!({ "workspaceId": workspace }).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let digest = response.headers()["x-content-sha256"]
        .to_str()
        .unwrap()
        .to_owned();
    let bytes = to_bytes(response.into_body(), 1024 * 1024)
        .await
        .unwrap()
        .to_vec();
    (bytes, digest)
}

async fn configure_all_settings(deployment: &Router, operator: &str) {
    for (rule_id, key, value) in [
        (
            BACKGROUND_CHECK_BEFORE_START.id,
            LOOKBACK_DAYS.key,
            json!({"state": "operator", "value": {"kind": "days", "days": 90}}),
        ),
        (
            BACKGROUND_CHECK_BEFORE_START.id,
            START_DATE_TOLERANCE_DAYS.key,
            json!({"state": "operator", "value": {"kind": "days", "days": 5}}),
        ),
        (
            BACKGROUND_CHECK_BEFORE_START.id,
            ACCEPTED_OUTCOMES.key,
            json!({"state": "operator", "value": {"kind": "names", "names": ["clear"]}}),
        ),
        (
            BACKGROUND_CHECK_BEFORE_START.id,
            EXEMPT_ROLES_OR_COUNTRIES.key,
            json!({"state": "none"}),
        ),
        (
            BACKGROUND_CHECK_BEFORE_START.id,
            MATCH_KEY.key,
            json!({"state": "operator", "value": {"kind": "label", "label": "work_email"}}),
        ),
        (
            BACKGROUND_CHECK_BEFORE_START.id,
            MAX_UNMATCHED_RECORDS.key,
            json!({"state": "operator", "value": {"kind": "count", "count": 1}}),
        ),
        (
            TRAINING_COMPLETED_ON_HIRE.id,
            LOOKBACK_DAYS.key,
            json!({"state": "operator", "value": {"kind": "days", "days": 90}}),
        ),
        (
            TRAINING_COMPLETED_ON_HIRE.id,
            TRAINING_DUE_DAYS.key,
            json!({"state": "operator", "value": {"kind": "days", "days": 30}}),
        ),
        (
            TRAINING_COMPLETED_ON_HIRE.id,
            SELECTED_TRAINING_CONTENT.key,
            json!({"state": "operator", "value": {"kind": "names", "names": ["Security Onboarding"]}}),
        ),
        (
            TRAINING_COMPLETED_ON_HIRE.id,
            EXEMPT_ROLES_OR_COUNTRIES.key,
            json!({"state": "none"}),
        ),
        (
            TRAINING_COMPLETED_ON_HIRE.id,
            MAX_UNMATCHED_RECORDS.key,
            json!({"state": "operator", "value": {"kind": "count", "count": 1}}),
        ),
        (
            TRAINING_COMPLETED_ANNUALLY.id,
            RECURRENCE_DAYS.key,
            json!({"state": "operator", "value": {"kind": "days", "days": 365}}),
        ),
        (
            TRAINING_COMPLETED_ANNUALLY.id,
            SELECTED_TRAINING_CONTENT.key,
            json!({"state": "none"}),
        ),
        (
            TRAINING_COMPLETED_ANNUALLY.id,
            EXEMPT_ROLES_OR_COUNTRIES.key,
            json!({"state": "none"}),
        ),
        (
            TRAINING_COMPLETED_ANNUALLY.id,
            MAX_UNMATCHED_RECORDS.key,
            json!({"state": "operator", "value": {"kind": "count", "count": 1}}),
        ),
    ] {
        let (status, saved) = put_json(
            deployment,
            &format!("/api/test-catalog/{rule_id}/settings/{key}"),
            operator,
            value,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{rule_id}/{key}: {saved}");
    }
}

async fn seed_hr_roster(pool: &PgPool, workspace: &str, provider: Provider, people: Vec<Person>) {
    let mut tx = pool.begin().await.unwrap();
    hr_roster::record(
        &mut tx,
        workspace,
        provider,
        &Roster {
            as_of: Utc::now() - Duration::minutes(5),
            complete: true,
            people,
            sources: Vec::new(),
            conflicts: Vec::new(),
        },
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();
}

fn hr_person(id: &str, email: &str, days_ago: i64) -> Person {
    Person {
        id: id.to_owned(),
        status: Status::Active,
        source_status: "Active".to_owned(),
        start_date: Some((Utc::now() - Duration::days(days_ago)).date_naive()),
        end_date: None,
        work_email: Some(email.to_owned()),
        manager_id: None,
        department: Some("Engineering".to_owned()),
        title: Some("Engineer".to_owned()),
        sources: Vec::new(),
        country: Some("US".to_owned()),
        candidate_id: Some(format!("cand-{id}")),
        screening: None,
    }
}

#[test]
fn connector_setup_doc_and_setup_note_explain_screening_connector_limitation() {
    assert!(
        SETUP_NOTE.contains("No direct pre-employment screening connector exists until a vendor confirms a read-only credential"),
        "unexpected setup note: {SETUP_NOTE}"
    );
    let doc_path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/connector-setup.md");
    let doc = std::fs::read_to_string(&doc_path)
        .unwrap_or_else(|err| panic!("failed to read {}: {err}", doc_path.display()));
    assert!(
        doc.contains("## People joins setup"),
        "docs/connector-setup.md must contain ## People joins setup"
    );
    assert!(
        doc.contains("No direct pre-employment screening connector exists until a vendor confirms a read-only credential"),
        "docs/connector-setup.md must state the pre-employment screening vendor limitation"
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn end_to_end_people_joins_run_pin_export_and_offline_replay() {
    let pool = pool().await;
    let deployment = app(&pool, None);
    let workspace = access::random_token().unwrap();
    let operator =
        sign_in_with_presets(&pool, &deployment, &workspace, "priya", Role::Operator, &[]).await;

    // 1. Fresh workspace reports not_configured and explicit setupNote.
    let (status, initial) = get(&deployment, "/api/people-joins", &operator).await;
    assert_eq!(status, StatusCode::OK, "{initial}");
    assert_eq!(initial["health"], "not_configured");
    assert_eq!(initial["setupNote"], SETUP_NOTE);
    assert!(initial["hrRosterSources"].is_null());
    assert!(initial["latestScreeningImport"].is_null());
    assert!(initial["latestTrainingImport"].is_null());

    // 2. Seed synthetic multi-HR roster (BambooHR joiner + Deel tenured active person).
    seed_hr_roster(
        &pool,
        &workspace,
        Provider::Bamboohr,
        vec![hr_person("bhr-1", "alice@northwind.example", 20)],
    )
    .await;
    seed_hr_roster(
        &pool,
        &workspace,
        Provider::Deel,
        vec![hr_person("deel-1", "veteran@northwind.example", 420)],
    )
    .await;

    // 3. Activate ISO 27001 and adopt background-checks & awareness-training starter controls.
    activate_iso_27001(&deployment, &operator, &workspace, "priya").await;
    let shipped = library::shipped().unwrap();
    let (status, adopted) = post(
        &deployment,
        "/api/starter-controls/adoptions",
        &operator,
        json!({
            "workspaceId": workspace,
            "memberId": "priya",
            "requestId": "adopt-people-joins-controls",
            "libraryVersion": shipped.version,
            "packs": [{"framework": "iso-iec-27001", "edition": "2022"}],
            "entryIds": ["background-checks", "awareness-training"],
            "ownerMemberId": "priya",
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{adopted}");
    let created = adopted["adoption"]["created"].as_array().unwrap();
    let bg_control_id = created
        .iter()
        .find(|item| item["entryId"] == "background-checks")
        .unwrap()["controlId"]
        .as_str()
        .unwrap()
        .to_owned();
    let training_control_id = created
        .iter()
        .find(|item| item["entryId"] == "awareness-training")
        .unwrap()["controlId"]
        .as_str()
        .unwrap()
        .to_owned();

    // 4. Configure all 3 rules' operator settings.
    configure_all_settings(&deployment, &operator).await;

    // 5. Upload screening CSV (with sensitive extra columns that MUST be discarded) and training CSV.
    let today = Utc::now().date_naive();
    let screened_on = today - Duration::days(22);
    let trained_on = today - Duration::days(15);
    let annual_on = today - Duration::days(30);
    let pii_sentinel = "SENSITIVE_SSN_DO_NOT_STORE_987654321";

    let screening_csv = format!(
        "work_email,ssn,personal_email,report_url,record_id,status,outcome_category,completed_on\n\
         alice@northwind.example,{pii_sentinel},private@personal.invalid,https://vendor.invalid/r1,chk-001,completed,clear,{screened_on}\n"
    );
    let (status, screening_resp) = post(
        &deployment,
        "/api/people-joins/screening-imports",
        &operator,
        json!({
            "sourceKind": "screening_csv",
            "sourceName": "Checkr Q1 export",
            "fileName": "checkr-q1.csv",
            "complete": true,
            "csv": screening_csv,
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{screening_resp}");
    assert_eq!(screening_resp["import"]["recordCount"], 1);
    assert!(!screening_resp.to_string().contains(pii_sentinel));

    let training_csv = format!(
        "work_email,ssn,enrollment_id,campaign_name,status,completed_on\n\
         alice@northwind.example,{pii_sentinel},enr-1,Security Onboarding,Completed,{trained_on}\n\
         veteran@northwind.example,{pii_sentinel},enr-2,Annual Security 2026,Completed,{annual_on}\n"
    );
    let (status, training_raw) = raw_request(
        &deployment,
        Method::POST,
        "/api/people-joins/training-imports?sourceName=KnowBe4%20CSV&fileName=kb4.csv",
        Some(&operator),
        Some(ROUTER_ORIGIN),
        Some("text/csv"),
        Body::from(training_csv),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::CREATED,
        "{}",
        String::from_utf8_lossy(&training_raw)
    );
    let training_resp: Value = serde_json::from_slice(&training_raw).unwrap();
    assert_eq!(training_resp["import"]["recordCount"], 2);
    assert_eq!(training_resp["import"]["sourceKind"], "knowbe4_csv");

    // Before the first run, workspace has HR roster + imports => health is "configured".
    let (status, before_run) = get(&deployment, "/api/people-joins", &operator).await;
    assert_eq!(status, StatusCode::OK, "{before_run}");
    assert_eq!(before_run["health"], "configured");
    assert_eq!(before_run["hrRosterSources"]["complete"], true);

    // 6. Run all 3 people-joins checks synchronously.
    let (status, run_resp) =
        post(&deployment, "/api/people-joins/runs", &operator, json!({})).await;
    assert_eq!(status, StatusCode::CREATED, "{run_resp}");
    assert_eq!(run_resp["backgroundCheck"]["outcome"], "passed");
    assert_eq!(run_resp["trainingOnHire"]["outcome"], "passed");
    assert_eq!(run_resp["trainingAnnual"]["outcome"], "passed");
    let run_id = run_resp["run"]["id"].as_str().unwrap().to_owned();
    let bg_check_id = run_resp["backgroundCheck"]["checkId"]
        .as_str()
        .unwrap()
        .to_owned();
    let hire_check_id = run_resp["trainingOnHire"]["checkId"]
        .as_str()
        .unwrap()
        .to_owned();
    let annual_check_id = run_resp["trainingAnnual"]["checkId"]
        .as_str()
        .unwrap()
        .to_owned();

    // After a clean run, health is verified and all 3 activity events were recorded.
    let (status, after_run) = get(&deployment, "/api/people-joins", &operator).await;
    assert_eq!(status, StatusCode::OK, "{after_run}");
    assert_eq!(after_run["health"], "verified");
    assert_eq!(after_run["latestRun"]["id"], run_id.as_str());

    for event_kind in [SCREENING_IMPORTED, TRAINING_IMPORTED, COLLECTED] {
        let written: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM access_events WHERE workspace_id = $1 AND kind = $2",
        )
        .bind(&workspace)
        .bind(event_kind)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(written, 1, "expected 1 {event_kind} event");
    }

    // 7. Read sanitized run detail & replay Receipt offline bit-for-bit; verify ZERO PII stored.
    let (status, run_detail) = get(
        &deployment,
        &format!("/api/people-joins/runs/{run_id}"),
        &operator,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{run_detail}");
    assert!(!run_detail.to_string().contains(pii_sentinel));
    let receipt: Receipt = serde_json::from_value(run_detail["receipt"].clone()).unwrap();
    let replayed = receipt.replay();
    assert_eq!(
        portable::export(&workspace, &replayed.background_check)
            .unwrap()
            .check_id,
        bg_check_id
    );
    assert_eq!(
        portable::export(&workspace, &replayed.training_on_hire)
            .unwrap()
            .check_id,
        hire_check_id
    );
    assert_eq!(
        portable::export(&workspace, &replayed.training_annual)
            .unwrap()
            .check_id,
        annual_check_id
    );

    let db_screening_text: String = sqlx::query_scalar(
        "SELECT records::text FROM people_joins_screening_imports WHERE workspace_id = $1",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(!db_screening_text.contains(pii_sentinel));
    assert!(!db_screening_text.contains("personal.invalid"));
    assert!(!db_screening_text.contains("vendor.invalid"));

    // 8. Pin checks to background-checks and awareness-training controls.
    for (control_id, check_id, expected_revision) in [
        (&bg_control_id, &bg_check_id, 1),
        (&training_control_id, &hire_check_id, 1),
        (&training_control_id, &annual_check_id, 1),
    ] {
        let (status, review) = get(
            &deployment,
            &format!("/api/checks/{check_id}/review"),
            &operator,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{review}");
        let digest = review["evidenceRevisionDigest"].as_str().unwrap();
        let (status, link) = post(
            &deployment,
            &format!("/api/controls/{control_id}/evidence-links"),
            &operator,
            json!({
                "workspaceId": workspace,
                "memberId": "priya",
                "expectedRevision": expected_revision,
                "checkId": check_id,
                "evidenceRevisionDigest": digest,
            }),
        )
        .await;
        assert_eq!(
            status,
            StatusCode::CREATED,
            "{control_id}/{check_id}: {link}"
        );
        assert_eq!(link["link"]["result"], "passed");
    }

    // 9. Export all 3 checks via /api/checks/{id}/connector-record and verify offline!
    let rules: Vec<_> = replayable_rules().collect();
    let judges = replay_judges();
    for check_id in [&bg_check_id, &hire_check_id, &annual_check_id] {
        let (bytes, digest) = export_check(&deployment, &operator, &workspace, check_id).await;
        let verified =
            portable::verify_judged(bytes.as_slice(), &digest, rules.iter().copied(), &judges)
                .unwrap();
        assert_eq!(verified.check_id, check_id.as_str());
        assert_eq!(verified.outcome, ContractOutcome::Passed);
    }
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn failure_boundaries_unparseable_upload_empty_training_disconnected_hr_and_incomplete_knowbe4()
 {
    let pool = pool().await;
    let deployment = app(&pool, None);
    let workspace = access::random_token().unwrap();
    let operator =
        sign_in_with_presets(&pool, &deployment, &workspace, "priya", Role::Operator, &[]).await;

    configure_all_settings(&deployment, &operator).await;
    seed_hr_roster(
        &pool,
        &workspace,
        Provider::Bamboohr,
        vec![
            hr_person("bhr-1", "alice@northwind.example", 20),
            hr_person("bhr-2", "veteran@northwind.example", 420),
        ],
    )
    .await;

    let today = Utc::now().date_naive();
    let screened_on = today - Duration::days(22);

    // 1. Valid screening import succeeds; unparseable upload returns 400 without leaking cell
    //    values or clobbering the prior valid import.
    let (status, valid_screening) = post(
        &deployment,
        "/api/people-joins/screening-imports",
        &operator,
        json!({
            "sourceKind": "screening_csv",
            "sourceName": "Checkr valid",
            "csv": format!("work_email,status,outcome_category,completed_on\nalice@northwind.example,completed,clear,{screened_on}\n"),
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{valid_screening}");
    let valid_import_id = valid_screening["import"]["id"].as_str().unwrap().to_owned();

    let leak_sentinel = "SECRET_UNPARSEABLE_CELL_42";
    let (status, bad_screening) = post(
        &deployment,
        "/api/people-joins/screening-imports",
        &operator,
        json!({
            "sourceKind": "screening_csv",
            "sourceName": "Checkr corrupt",
            "csv": format!("work_email,status,outcome_category,completed_on\nalice@northwind.example,completed,clear,{leak_sentinel}\n"),
        }),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{bad_screening}");
    assert_eq!(bad_screening["error"], "people_joins_import_invalid");
    assert_eq!(bad_screening["detail"]["reason"], "invalid_date");
    assert_eq!(bad_screening["detail"]["row"], 2);
    assert!(!bad_screening.to_string().contains(leak_sentinel));

    let (status, state_after_bad) = get(&deployment, "/api/people-joins", &operator).await;
    assert_eq!(status, StatusCode::OK, "{state_after_bad}");
    assert_eq!(
        state_after_bad["latestScreeningImport"]["id"],
        valid_import_id.as_str()
    );

    // 2. Empty training source (no imports and no API snapshots): background check passes while
    //    both training checks record insufficient_evidence (source_unavailable), and health stays
    //    verified (never degraded/revoked).
    let (status, run_no_training) =
        post(&deployment, "/api/people-joins/runs", &operator, json!({})).await;
    assert_eq!(status, StatusCode::CREATED, "{run_no_training}");
    assert_eq!(run_no_training["backgroundCheck"]["outcome"], "passed");
    assert_eq!(
        run_no_training["trainingOnHire"]["outcome"],
        "insufficient_evidence"
    );
    assert_eq!(
        run_no_training["trainingAnnual"]["outcome"],
        "insufficient_evidence"
    );
    let (_, status_after) = get(&deployment, "/api/people-joins", &operator).await;
    assert_eq!(status_after["health"], "verified");
    assert_eq!(status_after["connectedHrProviders"], json!(["bamboohr"]));

    // 3. Valid manual training import + incomplete/anonymized KnowBe4 API snapshot:
    //    on-hire passes (manual CSV only), annual fails closed (incomplete KnowBe4 snapshot)!
    let trained_on = today - Duration::days(15);
    let annual_on = today - Duration::days(30);
    let (status, _) = post(
        &deployment,
        "/api/people-joins/training-imports",
        &operator,
        json!({
            "sourceKind": "knowbe4_csv",
            "sourceName": "KnowBe4 manual export",
            "csv": format!(
                "work_email,campaign_name,status,completed_on\n\
                 alice@northwind.example,Security Onboarding,completed,{trained_on}\n\
                 veteran@northwind.example,Annual Security,completed,{annual_on}\n"
            ),
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);

    let mut tx = pool.begin().await.unwrap();
    training_roster::record(
        &mut tx,
        &workspace,
        Provider::Knowbe4,
        &TrainingSnapshot {
            as_of: Utc::now(),
            complete: false,
            records: Vec::new(),
        },
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();

    let (status, run_incomplete_kb4) =
        post(&deployment, "/api/people-joins/runs", &operator, json!({})).await;
    assert_eq!(status, StatusCode::CREATED, "{run_incomplete_kb4}");
    assert_eq!(run_incomplete_kb4["trainingOnHire"]["outcome"], "passed");
    assert_eq!(
        run_incomplete_kb4["trainingAnnual"]["outcome"],
        "insufficient_evidence"
    );

    // 4. Disconnect BambooHR in connector_inventory -> all 3 checks report insufficient_evidence
    //    because no active HR roster remains, while people-joins health stays verified.
    sqlx::query(
        "INSERT INTO connector_inventory
             (workspace_id, provider, resources, disconnected_by_member_id, disconnected_at, updated_by_member_id)
         VALUES ($1, 'bamboohr', ARRAY['northwind'], 'priya', statement_timestamp(), 'priya')",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();

    let (status, run_hr_disconnected) =
        post(&deployment, "/api/people-joins/runs", &operator, json!({})).await;
    assert_eq!(status, StatusCode::CREATED, "{run_hr_disconnected}");
    assert_eq!(
        run_hr_disconnected["backgroundCheck"]["outcome"],
        "insufficient_evidence"
    );
    assert_eq!(
        run_hr_disconnected["trainingOnHire"]["outcome"],
        "insufficient_evidence"
    );
    assert_eq!(
        run_hr_disconnected["trainingAnnual"]["outcome"],
        "insufficient_evidence"
    );
    let (_, status_disconnected) = get(&deployment, "/api/people-joins", &operator).await;
    assert_eq!(status_disconnected["health"], "verified");
    assert!(status_disconnected["hrRosterSources"].is_null());
    // A disconnected HR system is not connected: nothing more will be collected from it.
    assert_eq!(status_disconnected["connectedHrProviders"], json!([]));

    // 5. An HR system connected, or configured on the server, before its first roster is named
    //    as connected while there is still no roster.
    sqlx::query(
        "INSERT INTO connector_inventory (workspace_id, provider, resources, updated_by_member_id)
         VALUES ($1, 'rippling', ARRAY['northwind'], 'priya')",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();
    let (_, status_uncollected) = get(&deployment, "/api/people-joins", &operator).await;
    assert!(status_uncollected["hrRosterSources"].is_null());
    assert_eq!(
        status_uncollected["connectedHrProviders"],
        json!(["rippling"])
    );
    let _configured = hr_roster::scope_configured_for_workspace(&workspace, [Provider::Deel]);
    let (_, status_configured) = get(&deployment, "/api/people-joins", &operator).await;
    assert!(status_configured["hrRosterSources"].is_null());
    assert_eq!(
        status_configured["connectedHrProviders"],
        json!(["deel", "rippling"])
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn a_file_imported_after_the_latest_run_is_named_until_a_run_reads_it() {
    let pool = pool().await;
    let deployment = app(&pool, None);
    let workspace = access::random_token().unwrap();
    let operator =
        sign_in_with_presets(&pool, &deployment, &workspace, "priya", Role::Operator, &[]).await;
    configure_all_settings(&deployment, &operator).await;
    seed_hr_roster(
        &pool,
        &workspace,
        Provider::Bamboohr,
        vec![hr_person("bhr-1", "alice@northwind.example", 20)],
    )
    .await;
    let today = Utc::now().date_naive();
    let screened_on = today - Duration::days(22);
    let trained_on = today - Duration::days(15);
    let screening = |source_name: &str, complete: bool| {
        json!({
            "sourceKind": "screening_csv",
            "sourceName": source_name,
            "complete": complete,
            "csv": format!("work_email,status,outcome_category,completed_on\nalice@northwind.example,completed,clear,{screened_on}\n"),
        })
    };
    let read_status = || get(&deployment, "/api/people-joins", &operator);

    let (status, imported) = post(
        &deployment,
        "/api/people-joins/screening-imports",
        &operator,
        screening("Checkr full", true),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{imported}");
    let (_, before_run) = read_status().await;
    assert_eq!(before_run["importsAfterLatestRun"], json!([]));

    let (status, run) = post(&deployment, "/api/people-joins/runs", &operator, json!({})).await;
    assert_eq!(status, StatusCode::CREATED, "{run}");
    assert_eq!(run["backgroundCheck"]["outcome"], "passed");
    let (_, after_run) = read_status().await;
    assert_eq!(after_run["importsAfterLatestRun"], json!([]));

    // A partial screening file imported after the run leaves its Passed in place, so it is named.
    let (status, partial) = post(
        &deployment,
        "/api/people-joins/screening-imports",
        &operator,
        screening("Checkr partial", false),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{partial}");
    let (_, after_partial) = read_status().await;
    assert_eq!(after_partial["latestRun"]["id"], run["run"]["id"]);
    assert_eq!(
        after_partial["latestRun"]["outcomes"]["backgroundCheck"],
        "passed"
    );
    assert_eq!(after_partial["importsAfterLatestRun"], json!(["screening"]));

    let (status, training) = post(
        &deployment,
        "/api/people-joins/training-imports",
        &operator,
        json!({
            "sourceKind": "knowbe4_csv",
            "sourceName": "KnowBe4 manual export",
            "csv": format!("work_email,campaign_name,status,completed_on\nalice@northwind.example,Security Onboarding,completed,{trained_on}\n"),
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{training}");
    let (_, after_training) = read_status().await;
    assert_eq!(
        after_training["importsAfterLatestRun"],
        json!(["screening", "training"])
    );

    // The next run reads both files: nothing is named, and the partial file reads as insufficient.
    let (status, rerun) = post(&deployment, "/api/people-joins/runs", &operator, json!({})).await;
    assert_eq!(status, StatusCode::CREATED, "{rerun}");
    assert_eq!(rerun["backgroundCheck"]["outcome"], "insufficient_evidence");
    let (_, after_rerun) = read_status().await;
    assert_eq!(after_rerun["latestRun"]["id"], rerun["run"]["id"]);
    assert_eq!(after_rerun["importsAfterLatestRun"], json!([]));

    // An older file outlives the one a run read only under a legal hold. It predates the run once
    // the newer file is purged, so it is not named.
    let held_id = partial["import"]["id"].as_str().unwrap().to_owned();
    sqlx::query(
        "INSERT INTO evidence_legal_holds
             (workspace_id, evidence_class, record_id, title, reason, placed_by_member_id, request_id)
         VALUES ($1, 'people_records', $2, 'Screening hold', 'Litigation freeze', 'priya', 'ian-910-hold')",
    )
    .bind(&workspace)
    .bind(format!("people_joins_screening_import:{held_id}"))
    .execute(&pool)
    .await
    .unwrap();
    let (status, newer) = post(
        &deployment,
        "/api/people-joins/screening-imports",
        &operator,
        screening("Checkr newer", true),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{newer}");
    let (status, read_newer) =
        post(&deployment, "/api/people-joins/runs", &operator, json!({})).await;
    assert_eq!(status, StatusCode::CREATED, "{read_newer}");
    // Stands in for the retention purge of the newer file; the held one is kept.
    let newer_id: i64 = newer["import"]["id"].as_str().unwrap().parse().unwrap();
    sqlx::query("DELETE FROM people_joins_screening_imports WHERE workspace_id = $1 AND id = $2")
        .bind(&workspace)
        .bind(newer_id)
        .execute(&pool)
        .await
        .unwrap();
    let (_, after_purge) = read_status().await;
    assert_eq!(after_purge["latestScreeningImport"]["id"], held_id.as_str());
    assert_eq!(after_purge["latestRun"]["id"], read_newer["run"]["id"]);
    assert_eq!(after_purge["importsAfterLatestRun"], json!([]));
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn permission_cross_workspace_and_input_validation_boundaries() {
    let pool = pool().await;
    let deployment = app(&pool, None);
    let ws_a = access::random_token().unwrap();
    let ws_b = access::random_token().unwrap();

    let admin_a =
        sign_in_with_presets(&pool, &deployment, &ws_a, "admin-a", Role::Operator, &[]).await;
    let admin_b =
        sign_in_with_presets(&pool, &deployment, &ws_b, "admin-b", Role::Operator, &[]).await;

    // Create a run in workspace A so we have a real run ID for cross-workspace testing.
    let (status, created_run) =
        post(&deployment, "/api/people-joins/runs", &admin_a, json!({})).await;
    assert_eq!(status, StatusCode::CREATED, "{created_run}");
    let run_id_a = created_run["run"]["id"].as_str().unwrap().to_owned();

    let routes: [(Method, String); 5] = [
        (Method::GET, "/api/people-joins".to_owned()),
        (
            Method::POST,
            "/api/people-joins/screening-imports".to_owned(),
        ),
        (
            Method::POST,
            "/api/people-joins/training-imports".to_owned(),
        ),
        (Method::POST, "/api/people-joins/runs".to_owned()),
        (Method::GET, format!("/api/people-joins/runs/{run_id_a}")),
    ];

    // 1. Unauthenticated callers receive 401 on every route.
    for (method, path) in &routes {
        let (status, _) = raw_request(
            &deployment,
            method.clone(),
            path,
            None,
            Some(ROUTER_ORIGIN),
            Some("application/json"),
            if *method == Method::GET {
                Body::empty()
            } else {
                Body::from("{}")
            },
        )
        .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{method} {path}");
    }

    // 2. External roles (Reviewer, Tester, Participant) and non-admin internal presets
    //    (ComplianceManager, ControlOwner, Contributor, Approver) receive 403 role_not_allowed on
    //    every route.
    let forbidden_cookies = [
        (
            "reviewer",
            sign_in_with_presets(&pool, &deployment, &ws_a, "rev", Role::Reviewer, &[]).await,
        ),
        (
            "tester",
            sign_in_with_presets(&pool, &deployment, &ws_a, "tst", Role::Tester, &[]).await,
        ),
        (
            "participant",
            sign_in_with_presets(&pool, &deployment, &ws_a, "par", Role::Participant, &[]).await,
        ),
        (
            "compliance_manager",
            sign_in_with_presets(
                &pool,
                &deployment,
                &ws_a,
                "cm",
                Role::Operator,
                &[Preset::ComplianceManager],
            )
            .await,
        ),
        (
            "control_owner",
            sign_in_with_presets(
                &pool,
                &deployment,
                &ws_a,
                "co",
                Role::Operator,
                &[Preset::ControlOwner],
            )
            .await,
        ),
        (
            "contributor",
            sign_in_with_presets(
                &pool,
                &deployment,
                &ws_a,
                "ct",
                Role::Operator,
                &[Preset::Contributor],
            )
            .await,
        ),
        (
            "approver",
            sign_in_with_presets(
                &pool,
                &deployment,
                &ws_a,
                "ap",
                Role::Operator,
                &[Preset::Approver],
            )
            .await,
        ),
    ];
    for (label, cookie) in &forbidden_cookies {
        for (method, path) in &routes {
            let (status, bytes) = raw_request(
                &deployment,
                method.clone(),
                path,
                Some(cookie),
                Some(ROUTER_ORIGIN),
                Some("application/json"),
                if *method == Method::GET {
                    Body::empty()
                } else {
                    Body::from("{}")
                },
            )
            .await;
            assert_eq!(status, StatusCode::FORBIDDEN, "{label} {method} {path}");
            let body: Value = serde_json::from_slice(&bytes).unwrap();
            assert_eq!(body["error"], "role_not_allowed", "{label} {method} {path}");
        }
    }

    // 3. Cross-workspace run read returns 404 with byte-identical body to a non-existent run ID.
    let (other_status, other_body) = raw_request(
        &deployment,
        Method::GET,
        &format!("/api/people-joins/runs/{run_id_a}"),
        Some(&admin_b),
        Some(ROUTER_ORIGIN),
        None,
        Body::empty(),
    )
    .await;
    let (missing_status, missing_body) = raw_request(
        &deployment,
        Method::GET,
        "/api/people-joins/runs/999999999",
        Some(&admin_b),
        Some(ROUTER_ORIGIN),
        None,
        Body::empty(),
    )
    .await;
    assert_eq!(other_status, StatusCode::NOT_FOUND);
    assert_eq!(missing_status, StatusCode::NOT_FOUND);
    assert_eq!(other_body, missing_body);
    assert_eq!(other_body, br#"{"error":"not_found"}"#);

    // 4. Malformed run IDs return 400 invalid_request.
    for bad_id in ["abc", "0", "-1", "01"] {
        let (status, body) = get(
            &deployment,
            &format!("/api/people-joins/runs/{bad_id}"),
            &admin_a,
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "bad_id={bad_id}: {body}");
        assert_eq!(body["error"], "invalid_request");
    }

    // 5. Unsupported Content-Type on upload returns 415 unsupported_media_type.
    let (status, bytes) = raw_request(
        &deployment,
        Method::POST,
        "/api/people-joins/screening-imports",
        Some(&admin_a),
        Some(ROUTER_ORIGIN),
        Some("text/plain"),
        Body::from("hello"),
    )
    .await;
    assert_eq!(status, StatusCode::UNSUPPORTED_MEDIA_TYPE);
    let body: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(body["error"], "unsupported_media_type");
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn import_endpoints_reject_urls_in_metadata_or_cells_and_mismatched_source_kinds() {
    let pool = pool().await;
    let deployment = app(&pool, None);
    let workspace = access::random_token().unwrap();
    let admin =
        sign_in_with_presets(&pool, &deployment, &workspace, "priya", Role::Operator, &[]).await;

    let secret_url = "https://token:secret@vendor.invalid/reports/ssn-123.pdf";

    // 1. URLs in sourceName / fileName rejected with 400 invalid_request (never echoed) on both
    //    JSON and text/csv upload paths.
    for (path, payload) in [
        (
            "/api/people-joins/screening-imports",
            json!({
                "sourceKind": "screening_csv",
                "sourceName": secret_url,
                "csv": "work_email,status\nalice@northwind.example,completed\n",
            }),
        ),
        (
            "/api/people-joins/screening-imports",
            json!({
                "sourceKind": "screening_csv",
                "sourceName": "Checkr export",
                "fileName": "http:report.csv",
                "csv": "work_email,status\nalice@northwind.example,completed\n",
            }),
        ),
        (
            "/api/people-joins/training-imports",
            json!({
                "sourceKind": "knowbe4_csv",
                "sourceName": secret_url,
                "csv": "work_email,status\nalice@northwind.example,completed\n",
            }),
        ),
        (
            "/api/people-joins/training-imports",
            json!({
                "sourceKind": "knowbe4_csv",
                "sourceName": "KnowBe4 export",
                "fileName": "mailto:alice@vendor.invalid",
                "csv": "work_email,status\nalice@northwind.example,completed\n",
            }),
        ),
    ] {
        let (status, body) = post(&deployment, path, &admin, payload).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{path}: {body}");
        assert_eq!(body["error"], "invalid_request");
        assert!(!body.to_string().contains("vendor.invalid"));
        assert!(!body.to_string().contains("token:secret"));
    }

    for (path, csv_body) in [
        (
            "/api/people-joins/screening-imports?sourceName=https%3A%2F%2Fvendor.invalid%2Fexport",
            "work_email,status\nalice@northwind.example,completed\n",
        ),
        (
            "/api/people-joins/screening-imports?sourceName=Checkr&fileName=file%3Areport.csv",
            "work_email,status\nalice@northwind.example,completed\n",
        ),
        (
            "/api/people-joins/training-imports?sourceName=https%3A%2F%2Fvendor.invalid%2Fkb4",
            "work_email,status\nalice@northwind.example,completed\n",
        ),
        (
            "/api/people-joins/training-imports?sourceName=KB4&fileName=javascript%3Aalert(1)",
            "work_email,status\nalice@northwind.example,completed\n",
        ),
    ] {
        let (status, bytes) = raw_request(
            &deployment,
            Method::POST,
            path,
            Some(&admin),
            Some(ROUTER_ORIGIN),
            Some("text/csv"),
            Body::from(csv_body),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{path}");
        let body: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(body["error"], "invalid_request");
        assert!(!body.to_string().contains("vendor.invalid"));
    }

    // 2. URLs in work_email / person_id / candidate_id / content_name return 400
    //    people_joins_import_invalid without echoing the URL.
    for (path, payload, expected_reason) in [
        (
            "/api/people-joins/screening-imports",
            json!({
                "sourceKind": "screening_csv",
                "sourceName": "Checkr",
                "csv": format!("work_email,status\n{secret_url},completed\n"),
            }),
            "invalid_email",
        ),
        (
            "/api/people-joins/screening-imports",
            json!({
                "sourceKind": "screening_csv",
                "sourceName": "Checkr",
                "csv": format!("person_id,status\n{secret_url},completed\n"),
            }),
            "invalid_row",
        ),
        (
            "/api/people-joins/training-imports",
            json!({
                "sourceKind": "knowbe4_csv",
                "sourceName": "KnowBe4",
                "csv": format!("work_email,content_name,status\nalice@northwind.example,{secret_url},completed\n"),
            }),
            "invalid_row",
        ),
    ] {
        let (status, body) = post(&deployment, path, &admin, payload).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{path}: {body}");
        assert_eq!(body["error"], "people_joins_import_invalid");
        assert_eq!(body["detail"]["reason"], expected_reason);
        assert!(!body.to_string().contains("vendor.invalid"));
        assert!(!body.to_string().contains("token:secret"));
    }

    // 3. Mismatched JSON (sourceKind, csv, records) combinations return 400 invalid_request on
    //    both screening and training import endpoints.
    for (path, payload) in [
        (
            "/api/people-joins/screening-imports",
            json!({
                "sourceKind": "screening_csv",
                "sourceName": "Mismatch screening",
                "records": [{
                    "workEmail": "alice@northwind.example",
                    "status": "completed",
                    "outcomeCategory": "clear",
                    "completedOn": "2026-03-01",
                }],
            }),
        ),
        (
            "/api/people-joins/screening-imports",
            json!({
                "sourceKind": "hris_fields",
                "sourceName": "Mismatch screening",
                "csv": "work_email,status\nalice@northwind.example,completed\n",
            }),
        ),
        (
            "/api/people-joins/training-imports",
            json!({
                "sourceKind": "knowbe4_csv",
                "sourceName": "Mismatch training",
                "records": [{
                    "workEmail": "alice@northwind.example",
                    "status": "completed",
                    "completedOn": "2026-03-01",
                }],
            }),
        ),
        (
            "/api/people-joins/training-imports",
            json!({
                "sourceKind": "hris_training_csv",
                "sourceName": "Mismatch training",
                "records": [{
                    "workEmail": "alice@northwind.example",
                    "status": "completed",
                    "completedOn": "2026-03-01",
                }],
            }),
        ),
        (
            "/api/people-joins/training-imports",
            json!({
                "sourceKind": "hris_fields",
                "sourceName": "Mismatch training",
                "csv": "work_email,status\nalice@northwind.example,completed\n",
            }),
        ),
    ] {
        let (status, body) = post(&deployment, path, &admin, payload).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{path}: {body}");
        assert_eq!(body["error"], "invalid_request");
    }

    // 4. Matching hris_fields + records succeeds on both endpoints (including multi-HR namespaced
    //    person_id values such as `bamboohr:1` and ordinary colon titles such as `Security: Part 1`).
    let (status, scr_ok) = post(
        &deployment,
        "/api/people-joins/screening-imports",
        &admin,
        json!({
            "sourceKind": "hris_fields",
            "sourceName": "BambooHR: Screening Fields",
            "records": [{
                "workEmail": "alice@northwind.example",
                "personId": "bamboohr:1",
                "status": "completed",
                "outcomeCategory": "clear",
                "completedOn": "2026-03-01",
            }],
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{scr_ok}");
    assert_eq!(scr_ok["import"]["sourceKind"], "hris_fields");

    let (status, trn_ok) = post(
        &deployment,
        "/api/people-joins/training-imports",
        &admin,
        json!({
            "sourceKind": "hris_fields",
            "sourceName": "BambooHR: Training Fields",
            "records": [{
                "workEmail": "alice@northwind.example",
                "contentName": "Security: Part 1",
                "status": "completed",
                "completedOn": "2026-03-01",
            }],
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{trn_ok}");
    assert_eq!(trn_ok["import"]["sourceKind"], "hris_fields");

    // 5. Hardened URL/path rejection: schemeless URLs, non-`://` schemes, and file paths are
    //    refused in sourceName, fileName, and import cells without echoing secrets.
    for (path, payload, sentinel) in [
        (
            "/api/people-joins/screening-imports",
            json!({
                "sourceKind": "screening_csv",
                "sourceName": "www.checkr.invalid/reports/secret-token-412",
                "csv": "work_email,status\nalice@northwind.example,completed\n",
            }),
            "secret-token-412",
        ),
        (
            "/api/people-joins/screening-imports",
            json!({
                "sourceKind": "screening_csv",
                "sourceName": "Checkr export",
                "fileName": "/var/hr/secret-screening-412.csv",
                "csv": "work_email,status\nalice@northwind.example,completed\n",
            }),
            "secret-screening-412",
        ),
        (
            "/api/people-joins/screening-imports",
            json!({
                "sourceKind": "screening_csv",
                "sourceName": "s3:secret-bucket-412",
                "csv": "work_email,status\nalice@northwind.example,completed\n",
            }),
            "secret-bucket-412",
        ),
        (
            "/api/people-joins/training-imports",
            json!({
                "sourceKind": "knowbe4_csv",
                "sourceName": "checkr.invalid?token=secret-query-412",
                "csv": "work_email,status\nalice@northwind.example,completed\n",
            }),
            "secret-query-412",
        ),
        (
            "/api/people-joins/training-imports",
            json!({
                "sourceKind": "knowbe4_csv",
                "sourceName": "KnowBe4 export",
                "fileName": r"\\fileserver\share\secret-training-412.csv",
                "csv": "work_email,status\nalice@northwind.example,completed\n",
            }),
            "secret-training-412",
        ),
        (
            "/api/people-joins/training-imports",
            json!({
                "sourceKind": "knowbe4_csv",
                "sourceName": "report data:text,secret-data-412",
                "csv": "work_email,status\nalice@northwind.example,completed\n",
            }),
            "secret-data-412",
        ),
        (
            "/api/people-joins/training-imports",
            json!({
                "sourceKind": "knowbe4_csv",
                "sourceName": "blob:null-secret-blob-412",
                "csv": "work_email,status\nalice@northwind.example,completed\n",
            }),
            "secret-blob-412",
        ),
    ] {
        let (status, body) = post(&deployment, path, &admin, payload).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{path}: {body}");
        assert_eq!(body["error"], "invalid_request");
        assert!(!body.to_string().contains(sentinel));
    }

    // 6. Malformed JSON returns 400 invalid_request without echoing payload bytes.
    let malformed_sentinel = "SECRET_MALFORMED_JSON_PAYLOAD_412";
    for path in [
        "/api/people-joins/screening-imports",
        "/api/people-joins/training-imports",
        "/api/people-joins/runs",
    ] {
        let (status, bytes) = raw_request(
            &deployment,
            Method::POST,
            path,
            Some(&admin),
            Some(ROUTER_ORIGIN),
            Some("application/json"),
            Body::from(format!(r#"{{"broken":"{malformed_sentinel}"#)),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{path}");
        let body: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(body["error"], "invalid_request", "{path}: {body}");
        assert!(!body.to_string().contains(malformed_sentinel));
    }

    // 7. Unknown PII field `"ssn"` in `hris_fields` is rejected by deny_unknown_fields with
    //    400 invalid_request and zero echo of the field name or value.
    let ssn_sentinel = "SECRET_SSN_PII_VALUE_987654321";
    for (path, payload) in [
        (
            "/api/people-joins/screening-imports",
            json!({
                "sourceKind": "hris_fields",
                "sourceName": "HRIS screening",
                "records": [{
                    "workEmail": "alice@northwind.example",
                    "status": "completed",
                    "outcomeCategory": "clear",
                    "completedOn": "2026-03-01",
                    "ssn": ssn_sentinel,
                }],
            }),
        ),
        (
            "/api/people-joins/training-imports",
            json!({
                "sourceKind": "hris_fields",
                "sourceName": "HRIS training",
                "records": [{
                    "workEmail": "alice@northwind.example",
                    "contentName": "Security Onboarding",
                    "status": "completed",
                    "completedOn": "2026-03-01",
                    "ssn": ssn_sentinel,
                }],
            }),
        ),
    ] {
        let (status, body) = post(&deployment, path, &admin, payload).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{path}: {body}");
        assert_eq!(body["error"], "invalid_request", "{path}: {body}");
        let serialized = body.to_string();
        assert!(!serialized.contains("ssn"), "{serialized}");
        assert!(!serialized.contains(ssn_sentinel), "{serialized}");
    }

    // 8. CSV query validation: `sourceKind=hris_fields` is rejected on text/csv, and CSV-only
    //    query params are rejected on application/json requests.
    let (status, bytes) = raw_request(
        &deployment,
        Method::POST,
        "/api/people-joins/training-imports?sourceKind=hris_fields&sourceName=Bad",
        Some(&admin),
        Some(ROUTER_ORIGIN),
        Some("text/csv"),
        Body::from("work_email,status\nalice@northwind.example,completed\n"),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let body: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(body["error"], "invalid_request");

    for (path, payload) in [
        (
            "/api/people-joins/screening-imports?sourceName=QuerySource",
            json!({
                "sourceKind": "screening_csv",
                "sourceName": "JsonSource",
                "csv": "work_email,status\nalice@northwind.example,completed\n",
            }),
        ),
        (
            "/api/people-joins/training-imports?sourceKind=knowbe4_csv",
            json!({
                "sourceKind": "knowbe4_csv",
                "sourceName": "JsonSource",
                "csv": "work_email,status\nalice@northwind.example,completed\n",
            }),
        ),
    ] {
        let (status, body) = post(&deployment, path, &admin, payload).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{path}: {body}");
        assert_eq!(body["error"], "invalid_request", "{path}: {body}");
    }

    // 9. Oversized imports (> BODY_LIMIT_3M) return 413 import_too_large.
    for path in [
        "/api/people-joins/screening-imports",
        "/api/people-joins/training-imports",
    ] {
        let (status, bytes) = raw_request(
            &deployment,
            Method::POST,
            path,
            Some(&admin),
            Some(ROUTER_ORIGIN),
            Some("text/csv"),
            Body::from(vec![b'a'; crate::limits::BODY_LIMIT_3M + 1]),
        )
        .await;
        assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE, "{path}");
        let body: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(body["error"], "import_too_large", "{path}: {body}");
    }

    // 10. POST /api/people-joins/runs accepts an empty body (201) and rejects > BODY_LIMIT_8K
    //     with 413 payload_too_large.
    let (status, empty_run_bytes) = raw_request(
        &deployment,
        Method::POST,
        "/api/people-joins/runs",
        Some(&admin),
        Some(ROUTER_ORIGIN),
        None,
        Body::empty(),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::CREATED,
        "{}",
        String::from_utf8_lossy(&empty_run_bytes)
    );

    let (status, oversized_run_bytes) = raw_request(
        &deployment,
        Method::POST,
        "/api/people-joins/runs",
        Some(&admin),
        Some(ROUTER_ORIGIN),
        Some("application/json"),
        Body::from(vec![b' '; crate::limits::BODY_LIMIT_8K + 1]),
    )
    .await;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
    let oversized_run: Value = serde_json::from_slice(&oversized_run_bytes).unwrap();
    assert_eq!(oversized_run["error"], "payload_too_large");
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn unsanitized_hris_person_screening_fails_closed_and_scrubs_receipt_and_observations() {
    let pool = pool().await;
    let deployment = app(&pool, None);
    let workspace = access::random_token().unwrap();
    let operator =
        sign_in_with_presets(&pool, &deployment, &workspace, "priya", Role::Operator, &[]).await;

    configure_all_settings(&deployment, &operator).await;

    let today = Utc::now().date_naive();
    let screened_on = today - Duration::days(22);
    let secret_url = "https://token:secret@vendor.invalid/report.pdf";
    let secret_path = "/var/hr/secret-adjudication-412.pdf";

    let mut alice = hr_person("bhr-1", "alice@northwind.example", 20);
    alice.screening = Some(PersonScreening {
        record_id: Some(secret_url.to_owned()),
        status: "completed".to_owned(),
        outcome_category: Some("clear".to_owned()),
        completed_on: Some(screened_on),
    });
    let mut bob = hr_person("bhr-2", "bob@northwind.example", 15);
    bob.screening = Some(PersonScreening {
        record_id: Some("chk-002".to_owned()),
        status: "completed".to_owned(),
        outcome_category: Some(secret_path.to_owned()),
        completed_on: Some(screened_on),
    });

    seed_hr_roster(&pool, &workspace, Provider::Bamboohr, vec![alice, bob]).await;

    let (status, run_resp) =
        post(&deployment, "/api/people-joins/runs", &operator, json!({})).await;
    assert_eq!(status, StatusCode::CREATED, "{run_resp}");
    assert_eq!(
        run_resp["backgroundCheck"]["outcome"], "insufficient_evidence",
        "{run_resp}"
    );
    let run_id: i64 = run_resp["run"]["id"].as_str().unwrap().parse().unwrap();
    let bg_check_id = run_resp["backgroundCheck"]["checkId"]
        .as_str()
        .unwrap()
        .to_owned();

    let forbidden_fragments = [
        secret_url,
        "vendor.invalid",
        "token:secret",
        "report.pdf",
        secret_path,
        "secret-adjudication-412",
        "/var/hr/",
    ];

    // 1. Raw persisted PostgreSQL receipt must contain ZERO raw URL/path bytes.
    let db_receipt_text: String = sqlx::query_scalar(
        "SELECT receipt::text FROM people_joins_runs WHERE workspace_id = $1 AND id = $2",
    )
    .bind(&workspace)
    .bind(run_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    for fragment in forbidden_fragments {
        assert!(
            !db_receipt_text.contains(fragment),
            "persisted receipt leaked `{fragment}`: {db_receipt_text}"
        );
    }

    // 2. API run detail contains zero raw URL/path bytes and replays offline to InsufficientEvidence.
    let (status, run_detail) = get(
        &deployment,
        &format!("/api/people-joins/runs/{run_id}"),
        &operator,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{run_detail}");
    let run_detail_text = run_detail.to_string();
    for fragment in forbidden_fragments {
        assert!(
            !run_detail_text.contains(fragment),
            "run detail leaked `{fragment}`"
        );
    }
    let receipt: Receipt = serde_json::from_value(run_detail["receipt"].clone()).unwrap();
    let replayed = receipt.replay();
    assert_eq!(
        replayed.background_check.outcome(),
        ContractOutcome::InsufficientEvidence
    );

    // 3. Exported connector check record & its observations contain ZERO raw URL/path bytes and
    //    verify offline to InsufficientEvidence.
    let (bytes, digest) = export_check(&deployment, &operator, &workspace, &bg_check_id).await;
    let export_text = String::from_utf8(bytes.clone()).unwrap();
    for fragment in forbidden_fragments {
        assert!(
            !export_text.contains(fragment),
            "exported check leaked `{fragment}`: {export_text}"
        );
    }
    let export_json: Value = serde_json::from_slice(&bytes).unwrap();
    let observations_text = export_json["record"]["observations"].to_string();
    for fragment in forbidden_fragments {
        assert!(
            !observations_text.contains(fragment),
            "exported observations leaked `{fragment}`: {observations_text}"
        );
    }
    let rules: Vec<_> = replayable_rules().collect();
    let judges = replay_judges();
    let verified =
        portable::verify_judged(bytes.as_slice(), &digest, rules.iter().copied(), &judges).unwrap();
    assert_eq!(verified.check_id, bg_check_id);
    assert_eq!(verified.outcome, ContractOutcome::InsufficientEvidence);
}

async fn seed_hr_roster_at(
    pool: &PgPool,
    workspace: &str,
    provider: Provider,
    minutes_ago: i64,
    people: Vec<Person>,
) {
    let mut tx = pool.begin().await.unwrap();
    hr_roster::record(
        &mut tx,
        workspace,
        provider,
        &Roster {
            as_of: Utc::now() - Duration::minutes(minutes_ago),
            complete: true,
            people,
            sources: Vec::new(),
            conflicts: Vec::new(),
        },
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();
}

async fn configure_background_check_settings(
    deployment: &Router,
    operator: &str,
    max_unmatched: u32,
) {
    for (key, value) in [
        (
            LOOKBACK_DAYS.key,
            json!({"state": "operator", "value": {"kind": "days", "days": 90}}),
        ),
        (
            START_DATE_TOLERANCE_DAYS.key,
            json!({"state": "operator", "value": {"kind": "days", "days": 5}}),
        ),
        (
            ACCEPTED_OUTCOMES.key,
            json!({"state": "operator", "value": {"kind": "names", "names": ["clear"]}}),
        ),
        (EXEMPT_ROLES_OR_COUNTRIES.key, json!({"state": "none"})),
        (
            MATCH_KEY.key,
            json!({"state": "operator", "value": {"kind": "label", "label": "work_email"}}),
        ),
        (
            MAX_UNMATCHED_RECORDS.key,
            json!({"state": "operator", "value": {"kind": "count", "count": max_unmatched}}),
        ),
    ] {
        let (status, saved) = put_json(
            deployment,
            &format!(
                "/api/test-catalog/{}/settings/{key}",
                BACKGROUND_CHECK_BEFORE_START.id
            ),
            operator,
            value,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "bg/{key}: {saved}");
    }
}

async fn run_bg_and_verify_offline_replay(
    deployment: &Router,
    operator: &str,
    workspace: &str,
    expected_outcome_str: &str,
    expected_outcome: ContractOutcome,
) -> (Value, i64, Vec<u8>, Value) {
    let (status, run_resp) = post(deployment, "/api/people-joins/runs", operator, json!({})).await;
    assert_eq!(status, StatusCode::CREATED, "{run_resp}");
    assert_eq!(
        run_resp["backgroundCheck"]["outcome"], expected_outcome_str,
        "{run_resp}"
    );
    let run_id_str = run_resp["run"]["id"].as_str().unwrap().to_owned();
    let run_id: i64 = run_id_str.parse().unwrap();
    let bg_check_id = run_resp["backgroundCheck"]["checkId"]
        .as_str()
        .unwrap()
        .to_owned();

    // 1. Offline Receipt::replay() reproduces the exact check_id and outcome.
    let (status, run_detail) = get(
        deployment,
        &format!("/api/people-joins/runs/{run_id_str}"),
        operator,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{run_detail}");
    let receipt: Receipt = serde_json::from_value(run_detail["receipt"].clone()).unwrap();
    let replayed = receipt.replay();
    assert_eq!(replayed.background_check.outcome(), expected_outcome);
    assert_eq!(
        portable::export(workspace, &replayed.background_check)
            .unwrap()
            .check_id,
        bg_check_id
    );

    // 2. Exported connector record verifies offline with portable::verify_judged.
    let (bytes, digest) = export_check(deployment, operator, workspace, &bg_check_id).await;
    let rules: Vec<_> = replayable_rules().collect();
    let judges = replay_judges();
    let verified =
        portable::verify_judged(bytes.as_slice(), &digest, rules.iter().copied(), &judges).unwrap();
    assert_eq!(verified.check_id, bg_check_id);
    assert_eq!(verified.outcome, expected_outcome);

    let export_json: Value = serde_json::from_slice(&bytes).unwrap();
    (run_resp, run_id, bytes, export_json)
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn ian_558_acceptance_fixtures_csv_and_hris_fields_end_to_end_with_offline_replay() {
    let pool = pool().await;
    let deployment = app(&pool, None);
    let workspace = access::random_token().unwrap();
    let operator =
        sign_in_with_presets(&pool, &deployment, &workspace, "priya", Role::Operator, &[]).await;

    let today = Utc::now().date_naive();
    let start_date = today - Duration::days(20);
    let screened_on = start_date - Duration::days(2);
    let late_date = start_date + Duration::days(6);

    // Seed a complete composed multi-HR roster (Rippling joiner + BambooHR tenured person) and
    // configure all 6 `people-joins-background-check-before-start` operator settings.
    let mut alice = hr_person("rip-1", "alice@northwind.example", 20);
    alice.start_date = Some(start_date);
    let mut veteran = hr_person("bhr-1", "veteran@northwind.example", 420);
    veteran.start_date = Some(today - Duration::days(420));

    seed_hr_roster(&pool, &workspace, Provider::Rippling, vec![alice]).await;
    seed_hr_roster(&pool, &workspace, Provider::Bamboohr, vec![veteran]).await;
    configure_background_check_settings(&deployment, &operator, 1).await;

    // -------------------------------------------------------------------------
    // Fixture 1: Bad file on a fresh workspace -> insufficient_evidence
    // -------------------------------------------------------------------------
    let pdf_sentinel = "SECRET_PDF_REPORT_PAYLOAD_558";
    let mut binary_pdf = b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n1 0 obj\n(".to_vec();
    binary_pdf.extend_from_slice(pdf_sentinel.as_bytes());
    binary_pdf.extend_from_slice(b")\nendobj\n%%EOF\n");

    let (status, pdf_resp_bytes) = raw_request(
        &deployment,
        Method::POST,
        "/api/people-joins/screening-imports",
        Some(&operator),
        Some(ROUTER_ORIGIN),
        Some("application/pdf"),
        Body::from(binary_pdf.clone()),
    )
    .await;
    assert_eq!(status, StatusCode::UNSUPPORTED_MEDIA_TYPE);
    let pdf_resp: Value = serde_json::from_slice(&pdf_resp_bytes).unwrap();
    assert_eq!(pdf_resp["error"], "unsupported_media_type");
    assert!(!pdf_resp.to_string().contains(pdf_sentinel));

    let ragged_sentinel = "SECRET_RAGGED_CELL_558";
    let adverse_sentinel = "SECRET_ADVERSE_ADJUDICATION_558";
    for (payload, expected_reason, sentinel) in [
        (binary_pdf, "invalid_utf8", pdf_sentinel),
        (
            format!("work_email,status\nalice@northwind.example,completed,{ragged_sentinel}\n")
                .into_bytes(),
            "ragged_row",
            ragged_sentinel,
        ),
        (
            format!(
                "work_email,report_id,status,result,adjudication,completed_at\n\
                 alice@northwind.example,rpt-1,completed,clear,{adverse_sentinel},{screened_on}T14:30:00Z\n"
            )
            .into_bytes(),
            "duplicate_header",
            adverse_sentinel,
        ),
    ] {
        let (status, resp_bytes) = raw_request(
            &deployment,
            Method::POST,
            "/api/people-joins/screening-imports?sourceName=Bad%20Export&fileName=bad.csv",
            Some(&operator),
            Some(ROUTER_ORIGIN),
            Some("text/csv"),
            Body::from(payload),
        )
        .await;
        assert_eq!(
            status,
            StatusCode::BAD_REQUEST,
            "reason={expected_reason}: {}",
            String::from_utf8_lossy(&resp_bytes)
        );
        let body: Value = serde_json::from_slice(&resp_bytes).unwrap();
        assert_eq!(body["error"], "people_joins_import_invalid");
        assert_eq!(body["detail"]["reason"], expected_reason);
        assert!(
            !body.to_string().contains(sentinel),
            "bad-file response leaked sentinel `{sentinel}`: {body}"
        );
    }

    let stored_imports: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM people_joins_screening_imports WHERE workspace_id = $1",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(stored_imports, 0);

    let (bad_run, _, _, _) = run_bg_and_verify_offline_replay(
        &deployment,
        &operator,
        &workspace,
        "insufficient_evidence",
        ContractOutcome::InsufficientEvidence,
    )
    .await;
    assert_eq!(
        bad_run["backgroundCheck"]["reasons"],
        json!(["source_unavailable"])
    );

    // -------------------------------------------------------------------------
    // Fixture 2: On-time screening via raw text/csv Checkr-style export with
    //            RFC 3339 `completed_at` -> passed (zero PII stored/returned)
    // -------------------------------------------------------------------------
    let pii_sentinels = [
        "SENTINEL_SSN_558_987654321",
        "SENTINEL_DOB_558_1991_05_14",
        "sentinel_558@personal.invalid",
        "SENTINEL_ADDR_558_742_EVERGREEN",
        "SENTINEL_PDF_BLOB_558_BASE64",
        "https://vendor.invalid/SENTINEL_REPORT_URL_558.pdf",
        "SENTINEL_CRIMINAL_HISTORY_558",
    ];
    let on_time_csv = format!(
        "work_email,report_id,status,result,completed_at,ssn,dob,personal_email,home_address,report_pdf,report_url,criminal_history\n\
         alice@northwind.example,chk-558-ontime,completed,clear,{screened_on}T14:30:00Z,{},{},{},{},{},{},{}\n",
        pii_sentinels[0],
        pii_sentinels[1],
        pii_sentinels[2],
        pii_sentinels[3],
        pii_sentinels[4],
        pii_sentinels[5],
        pii_sentinels[6],
    );
    let (status, import_bytes) = raw_request(
        &deployment,
        Method::POST,
        "/api/people-joins/screening-imports?sourceName=Checkr%20CSV&fileName=checkr-558.csv",
        Some(&operator),
        Some(ROUTER_ORIGIN),
        Some("text/csv"),
        Body::from(on_time_csv),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::CREATED,
        "{}",
        String::from_utf8_lossy(&import_bytes)
    );
    let import_resp_text = String::from_utf8(import_bytes).unwrap();
    let import_resp: Value = serde_json::from_str(&import_resp_text).unwrap();
    assert_eq!(import_resp["import"]["sourceKind"], "screening_csv");
    assert_eq!(import_resp["import"]["recordCount"], 1);

    let (_, pass_run_id, pass_export_bytes, pass_export_json) = run_bg_and_verify_offline_replay(
        &deployment,
        &operator,
        &workspace,
        "passed",
        ContractOutcome::Passed,
    )
    .await;

    let db_records_text: String = sqlx::query_scalar(
        "SELECT records::text FROM people_joins_screening_imports
         WHERE workspace_id = $1 ORDER BY id DESC LIMIT 1",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    let db_receipt_text: String = sqlx::query_scalar(
        "SELECT receipt::text FROM people_joins_runs WHERE workspace_id = $1 AND id = $2",
    )
    .bind(&workspace)
    .bind(pass_run_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    let pass_export_text = String::from_utf8(pass_export_bytes).unwrap();
    for (surface, text) in [
        ("http_import_response", import_resp_text.as_str()),
        ("db_screening_records", db_records_text.as_str()),
        ("db_run_receipt", db_receipt_text.as_str()),
        ("exported_connector_record", pass_export_text.as_str()),
    ] {
        for sentinel in pii_sentinels {
            assert!(
                !text.contains(sentinel),
                "{surface} leaked sensitive sentinel `{sentinel}`"
            );
        }
    }

    let pass_obs = pass_export_json["record"]["observations"]
        .as_array()
        .unwrap()
        .iter()
        .find(|o| o["key"] == "joiner-0")
        .unwrap();
    let pass_detail = pass_obs["detail"].as_str().unwrap();
    assert!(
        pass_detail.contains("completed")
            && pass_detail.contains("clear")
            && pass_detail.contains(&screened_on.to_string())
            && pass_detail.contains(&start_date.to_string())
            && pass_detail.contains("-2 days"),
        "on-time observation must report status, outcome, dates, and days between: {pass_detail}"
    );

    // -------------------------------------------------------------------------
    // Fixture 3: Late screening via raw text/csv (`start_date + 6 > 5`) -> failed
    // -------------------------------------------------------------------------
    let late_csv = format!(
        "work_email,report_id,status,result,completed_at\n\
         alice@northwind.example,chk-558-late,completed,clear,{late_date}T09:15:00Z\n"
    );
    let (status, late_import_bytes) = raw_request(
        &deployment,
        Method::POST,
        "/api/people-joins/screening-imports?sourceName=Checkr%20Late&fileName=checkr-late.csv",
        Some(&operator),
        Some(ROUTER_ORIGIN),
        Some("text/csv"),
        Body::from(late_csv),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::CREATED,
        "{}",
        String::from_utf8_lossy(&late_import_bytes)
    );

    let (_, _, _, late_export_json) = run_bg_and_verify_offline_replay(
        &deployment,
        &operator,
        &workspace,
        "failed",
        ContractOutcome::Failed,
    )
    .await;
    let late_obs = late_export_json["record"]["observations"]
        .as_array()
        .unwrap()
        .iter()
        .find(|o| o["key"] == "joiner-0")
        .unwrap();
    let late_label = late_obs["label"].as_str().unwrap().to_ascii_lowercase();
    let late_detail = late_obs["detail"].as_str().unwrap();
    assert!(
        late_label.contains("late")
            && late_detail.contains(&late_date.to_string())
            && late_detail.contains(&start_date.to_string())
            && late_detail.contains("clear")
            && late_detail.contains("6 days"),
        "late observation must cite late timing, dates, and outcome: {late_obs}"
    );

    // -------------------------------------------------------------------------
    // Fixture 4: Missing screening via raw text/csv -> failed (within limit)
    //            & insufficient_evidence (over limit), unmatched on both sides
    // -------------------------------------------------------------------------
    let orphan_csv = format!(
        "work_email,report_id,status,result,completed_on\n\
         orphan@northwind.example,chk-558-orphan,completed,clear,{screened_on}\n"
    );
    let (status, orphan_import_bytes) = raw_request(
        &deployment,
        Method::POST,
        "/api/people-joins/screening-imports?sourceName=Checkr%20Orphan&fileName=checkr-orphan.csv",
        Some(&operator),
        Some(ROUTER_ORIGIN),
        Some("text/csv"),
        Body::from(orphan_csv),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::CREATED,
        "{}",
        String::from_utf8_lossy(&orphan_import_bytes)
    );

    // With max_unmatched_records = 1: 1 missing joiner <= 1 -> Failed, reporting both sides.
    let (_, _, _, missing_fail_json) = run_bg_and_verify_offline_replay(
        &deployment,
        &operator,
        &workspace,
        "failed",
        ContractOutcome::Failed,
    )
    .await;
    let missing_observations = missing_fail_json["record"]["observations"]
        .as_array()
        .unwrap();
    let missing_joiner_obs = missing_observations
        .iter()
        .find(|o| o["key"] == "joiner-0")
        .unwrap();
    let missing_joiner_label = missing_joiner_obs["label"]
        .as_str()
        .unwrap()
        .to_ascii_lowercase();
    let missing_joiner_detail = missing_joiner_obs["detail"].as_str().unwrap();
    assert!(
        missing_joiner_label.contains("missing screening")
            && missing_joiner_detail.contains("alice@northwind.example"),
        "expected missing-joiner observation: {missing_joiner_obs}"
    );
    let orphan_screening_obs = missing_observations
        .iter()
        .find(|o| o["key"] == "unmatched-screening-0")
        .unwrap();
    let orphan_screening_label = orphan_screening_obs["label"]
        .as_str()
        .unwrap()
        .to_ascii_lowercase();
    let orphan_screening_detail = orphan_screening_obs["detail"].as_str().unwrap();
    assert!(
        orphan_screening_label.contains("unmatched screening")
            && orphan_screening_detail.contains("orphan@northwind.example"),
        "expected unmatched-screening observation: {orphan_screening_obs}"
    );

    // Update max_unmatched_records = 0: 1 missing joiner > 0 -> InsufficientEvidence.
    let (status, updated_limit) = put_json(
        &deployment,
        &format!(
            "/api/test-catalog/{}/settings/{}",
            BACKGROUND_CHECK_BEFORE_START.id, MAX_UNMATCHED_RECORDS.key
        ),
        &operator,
        json!({"state": "operator", "value": {"kind": "count", "count": 0}}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{updated_limit}");

    let (_, _, _, over_limit_json) = run_bg_and_verify_offline_replay(
        &deployment,
        &operator,
        &workspace,
        "insufficient_evidence",
        ContractOutcome::InsufficientEvidence,
    )
    .await;
    assert!(
        over_limit_json["record"]["observations"]
            .as_array()
            .unwrap()
            .iter()
            .any(|o| o["key"] == "evidence-gap-unmatched")
    );

    // -------------------------------------------------------------------------
    // Fixture 5: `sourceKind: "hris_fields"` structured records & direct
    //            `hr_roster::Person.screening` -> passed and failed
    // -------------------------------------------------------------------------
    let (status, hris_pass_import) = post(
        &deployment,
        "/api/people-joins/screening-imports",
        &operator,
        json!({
            "sourceKind": "hris_fields",
            "sourceName": "Rippling HRIS screening fields",
            "complete": true,
            "records": [{
                "workEmail": "alice@northwind.example",
                "recordId": "hris-558-clear",
                "status": "completed",
                "outcomeCategory": "clear",
                "completedOn": screened_on.to_string(),
            }],
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{hris_pass_import}");
    assert_eq!(hris_pass_import["import"]["sourceKind"], "hris_fields");
    run_bg_and_verify_offline_replay(
        &deployment,
        &operator,
        &workspace,
        "passed",
        ContractOutcome::Passed,
    )
    .await;

    let (status, hris_fail_import) = post(
        &deployment,
        "/api/people-joins/screening-imports",
        &operator,
        json!({
            "sourceKind": "hris_fields",
            "sourceName": "Rippling HRIS screening fields",
            "complete": true,
            "records": [{
                "workEmail": "alice@northwind.example",
                "recordId": "hris-558-consider",
                "status": "completed",
                "outcomeCategory": "consider",
                "completedOn": screened_on.to_string(),
            }],
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{hris_fail_import}");
    let (_, _, _, hris_fail_json) = run_bg_and_verify_offline_replay(
        &deployment,
        &operator,
        &workspace,
        "failed",
        ContractOutcome::Failed,
    )
    .await;
    let hris_fail_obs = hris_fail_json["record"]["observations"]
        .as_array()
        .unwrap()
        .iter()
        .find(|o| o["key"] == "joiner-0")
        .unwrap();
    let hris_fail_detail = hris_fail_obs["detail"].as_str().unwrap();
    assert!(
        hris_fail_detail.contains("consider"),
        "expected rejected outcome detail: {hris_fail_obs}"
    );

    // Direct `hr_roster::Person.screening` on a separate workspace with NO screening import.
    let ws_direct = access::random_token().unwrap();
    let op_direct =
        sign_in_with_presets(&pool, &deployment, &ws_direct, "priya", Role::Operator, &[]).await;
    configure_background_check_settings(&deployment, &op_direct, 0).await;

    let direct_imports: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM people_joins_screening_imports WHERE workspace_id = $1",
    )
    .bind(&ws_direct)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(direct_imports, 0);

    let mut alice_direct_pass = hr_person("rip-direct-1", "alice@northwind.example", 20);
    alice_direct_pass.start_date = Some(start_date);
    alice_direct_pass.screening = Some(PersonScreening {
        record_id: Some("hris-direct-ontime".to_owned()),
        status: "completed".to_owned(),
        outcome_category: Some("clear".to_owned()),
        completed_on: Some(screened_on),
    });
    seed_hr_roster_at(
        &pool,
        &ws_direct,
        Provider::Rippling,
        10,
        vec![alice_direct_pass],
    )
    .await;
    run_bg_and_verify_offline_replay(
        &deployment,
        &op_direct,
        &ws_direct,
        "passed",
        ContractOutcome::Passed,
    )
    .await;

    let mut alice_direct_late = hr_person("rip-direct-1", "alice@northwind.example", 20);
    alice_direct_late.start_date = Some(start_date);
    alice_direct_late.screening = Some(PersonScreening {
        record_id: Some("hris-direct-late".to_owned()),
        status: "completed".to_owned(),
        outcome_category: Some("clear".to_owned()),
        completed_on: Some(late_date),
    });
    seed_hr_roster_at(
        &pool,
        &ws_direct,
        Provider::Rippling,
        1,
        vec![alice_direct_late],
    )
    .await;
    run_bg_and_verify_offline_replay(
        &deployment,
        &op_direct,
        &ws_direct,
        "failed",
        ContractOutcome::Failed,
    )
    .await;
}
