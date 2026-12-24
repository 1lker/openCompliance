//! Router-level integration tests for IAN-99 (internal audits, management reviews,
//! nonconformities/corrective actions, engagement pinning, exception-noted conversion,
//! Overview/My work overdue surfacing, and permission boundaries).

use std::path::Path;

use axum::{
    Router,
    body::{Body, to_bytes},
    http::{Method, Request, StatusCode, header},
};
use chrono::{Days, NaiveDate};
use serde_json::{Value, json};
use sqlx::PgPool;
use tower::ServiceExt;

use crate::{
    AppState,
    access::{self, AccessPolicy, Role},
    capabilities::Preset,
    control_register::TODAY_UTC,
};

mod engagement_pinning;
mod reviewer_access;

const ORIGIN: &str = "http://127.0.0.1:3000";

async fn pool() -> PgPool {
    crate::test_support::connect_and_migrate_env("OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL")
        .await
}

fn signed_app(pool: &PgPool) -> Router {
    let state = AppState {
        pool: pool.clone(),
        evidence_store: None,
        access: AccessPolicy::new(ORIGIN, false, false).unwrap(),
        oidc: None,
        github: None,
    };
    crate::handoff_package::signed_app(state, Path::new("unused"))
}

async fn raw_call(
    app: &Router,
    method: Method,
    path: &str,
    cookie: Option<&str>,
    body: Option<Value>,
) -> (StatusCode, Vec<u8>, bool) {
    let mut request = Request::builder().method(method).uri(path);
    if body.is_some() {
        request = request
            .header(header::ORIGIN, ORIGIN)
            .header(header::CONTENT_TYPE, "application/json");
    }
    if let Some(cookie) = cookie {
        request = request.header(header::COOKIE, cookie);
    }
    let request = request
        .body(body.map_or_else(Body::empty, |value| Body::from(value.to_string())))
        .unwrap();
    let response = app.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let is_zip = response
        .headers()
        .get(header::CONTENT_TYPE)
        .is_some_and(|value| value == "application/zip");
    let bytes = to_bytes(response.into_body(), 2 * 1024 * 1024)
        .await
        .unwrap()
        .to_vec();
    (status, bytes, is_zip)
}

async fn call(
    app: &Router,
    method: Method,
    path: &str,
    cookie: &str,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let (status, bytes, is_zip) = raw_call(app, method, path, Some(cookie), body).await;
    if is_zip {
        return (status, crate::handoff_package::test_support::unpack(&bytes));
    }
    let parsed = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, parsed)
}

async fn get(app: &Router, path: &str, cookie: &str) -> (StatusCode, Value) {
    call(app, Method::GET, path, cookie, None).await
}

async fn post(app: &Router, path: &str, cookie: &str, body: Value) -> (StatusCode, Value) {
    call(app, Method::POST, path, cookie, Some(body)).await
}

async fn put(app: &Router, path: &str, cookie: &str, body: Value) -> (StatusCode, Value) {
    call(app, Method::PUT, path, cookie, Some(body)).await
}

async fn today(pool: &PgPool) -> NaiveDate {
    sqlx::query_scalar(sqlx::AssertSqlSafe(format!("SELECT {TODAY_UTC}")))
        .fetch_one(pool)
        .await
        .unwrap()
}

fn days_ago(day: NaiveDate, days: u64) -> NaiveDate {
    day.checked_sub_days(Days::new(days)).unwrap()
}

fn days_ahead(day: NaiveDate, days: u64) -> NaiveDate {
    day.checked_add_days(Days::new(days)).unwrap()
}

fn assert_no_active_key(value: &Value, context: &str) {
    match value {
        Value::Object(map) => {
            assert!(
                !map.contains_key("active"),
                "restricted field `active` leaked in {context}: {value}"
            );
            for child in map.values() {
                assert_no_active_key(child, context);
            }
        }
        Value::Array(items) => {
            for item in items {
                assert_no_active_key(item, context);
            }
        }
        _ => {}
    }
}

async fn sign_in_as(
    pool: &PgPool,
    app: &Router,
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
    let response = app
        .clone()
        .oneshot(
            Request::post("/api/session")
                .header(header::ORIGIN, ORIGIN)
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

async fn create_control(
    app: &Router,
    workspace: &str,
    (actor, cookie): (&str, &str),
    owner: &str,
    next_review_on: NaiveDate,
    request_id: &str,
    title: &str,
) -> String {
    let (status, body) = post(
        app,
        "/api/controls",
        cookie,
        json!({
            "workspaceId": workspace,
            "memberId": actor,
            "requestId": request_id,
            "title": title,
            "objective": "Synthetic objective for internal audit test",
            "scope": "Synthetic scope",
            "ownerMemberId": owner,
            "applicability": "applicable",
            "nextReviewOn": next_review_on
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    body["control"]["id"].as_str().unwrap().to_owned()
}

fn complete_inputs_json() -> Value {
    json!([
        { "key": "prior_actions", "status": "addressed", "summary": "All prior actions reviewed." },
        { "key": "context_and_scope_changes", "status": "addressed", "summary": "Scope unchanged." },
        { "key": "performance_and_control_health", "status": "addressed", "summary": "Controls monitored." },
        { "key": "incidents_and_exercises", "status": "addressed", "summary": "Zero major incidents." },
        { "key": "audit_results_and_nonconformities", "status": "addressed", "summary": "Internal audit and closed nonconformity reviewed." },
        { "key": "risk_assessment_and_exceptions", "status": "addressed", "summary": "Risk register current." },
        { "key": "supplier_security", "status": "not_applicable", "notApplicableReason": "No new critical suppliers onboarded in period." },
        { "key": "stakeholder_feedback_and_improvement", "status": "addressed", "summary": "Approved continuous improvement priorities." }
    ])
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn governance_registers_isolate_links_and_reject_stale_revisions() {
    let pool = pool().await;
    let app = signed_app(&pool);
    let workspace = access::random_token().unwrap();
    let other = access::random_token().unwrap();
    let owner = sign_in_as(&pool, &app, &workspace, "owner", Role::Operator, &[]).await;
    let outsider = sign_in_as(&pool, &app, &other, "owner", Role::Operator, &[]).await;
    let control = create_control(
        &app,
        &workspace,
        ("owner", &owner),
        "owner",
        days_ahead(today(&pool).await, 30),
        "access-control",
        "Review access",
    )
    .await;
    let mut input = json!({
        "workspaceId": other, "memberId": "owner", "requestId": "create",
        "details":{"status":"active","owedTo":"Customer","obligationKind":"contractual","nextReview":"2027-06-01"},
        "kind": "obligation", "title": "Quarterly reviews", "source": "Contract",
        "requirement": "Review access", "ownerMemberId": "owner", "linkedIds": [control],
    });
    let path = "/api/governance";
    let (status, _) = post(&app, path, &outsider, input.clone()).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    input["workspaceId"] = json!(workspace);
    for (key, value) in [
        ("status", "not_applicable"),
        ("sourceUrl", "javascript:alert(1)"),
        ("lastReviewed", "2027-06-02"),
        ("organisationRole", "both"),
    ] {
        let mut bad = input.clone();
        bad["details"][key] = json!(value);
        assert_eq!(
            post(&app, path, &owner, bad).await.0,
            StatusCode::BAD_REQUEST
        );
    }
    let (status, receipt) = post(&app, path, &owner, input.clone()).await;
    assert_eq!(status, StatusCode::CREATED, "{receipt}");
    let id = receipt["id"].as_str().unwrap();
    let read = format!("{path}?kind=obligation&record={id}");
    let missing = format!("{path}?kind=obligation&record=9223372036854775807");
    let foreign = raw_call(&app, Method::GET, &read, Some(&outsider), None).await;
    assert_eq!(foreign.0, StatusCode::NOT_FOUND);
    assert_eq!(
        foreign,
        raw_call(&app, Method::GET, &missing, Some(&outsider), None).await
    );
    let edit = format!("{path}/{id}");
    input["requestId"] = json!("edit");
    input["expectedRevision"] = json!(1);
    input["linkedIds"] = json!([]);
    let (status, _) = put(&app, &edit, &owner, input.clone()).await;
    assert_eq!(status, StatusCode::OK);
    input["requestId"] = json!("stale");
    let (status, _) = put(&app, &edit, &owner, input).await;
    assert_eq!(status, StatusCode::CONFLICT);
    let (_, page) = get(&app, &read, &owner).await;
    assert_eq!(page["records"][0]["revision"], 2);
    assert_eq!(page["records"][0]["links"], json!([]));

    // A process keeps its recovery time within the tolerable downtime, and links and exercises
    // only what its own workspace holds.
    let asset = |workspace: String, name: &'static str| {
        let pool = pool.clone();
        async move {
            sqlx::query_scalar::<_, String>(
                "INSERT INTO assets (workspace_id, kind, name, state, owner_member_id, review_due_on,
                     first_seen_at, last_seen_at, changed_at, created_by_member_id, request_id)
                 VALUES ($1, 'system', $2, 'active', 'owner', '2027-06-01', now(), now(), now(),
                         'owner', 'asset') RETURNING id::text",
            )
            .bind(workspace)
            .bind(name)
            .fetch_one(&pool)
            .await
            .unwrap()
        }
    };
    let own = asset(workspace.clone(), "Orders").await;
    let theirs = asset(other.clone(), "Their orders").await;
    let process = |request: &str, scope: &str, asset: &str, recovery: i32| {
        json!({
            "workspaceId": scope, "memberId": "owner", "requestId": request, "kind": "process",
            "title": "Dispatch", "ownerMemberId": "owner", "linkedIds": [asset],
            "details": {"status": "active", "nextReview": "2027-06-01", "impactLevel": "critical",
                "impact": "No deliveries", "tolerableMinutes": 240, "recoveryTimeMinutes": recovery},
        })
    };
    for (body, expected) in [
        (
            process("late", &workspace, &own, 241),
            StatusCode::BAD_REQUEST,
        ),
        (
            process("foreign", &workspace, &theirs, 60),
            StatusCode::NOT_FOUND,
        ),
        (
            process("process", &workspace, &own, 60),
            StatusCode::CREATED,
        ),
    ] {
        let (status, answer) = post(&app, path, &owner, body).await;
        assert_eq!(status, expected, "{answer}");
    }
    let (status, foreign) = post(
        &app,
        path,
        &outsider,
        process("theirs", &other, &theirs, 60),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{foreign}");
    let list = format!("{path}?kind=process");
    let (_, page) = get(&app, &list, &owner).await;
    assert_eq!(page["records"].as_array().unwrap().len(), 1);
    assert_eq!(page["records"][0]["links"][0]["title"], "Orders");
    let (status, drill) = post(
        &app,
        "/api/incidents",
        &owner,
        json!({
            "workspaceId": workspace, "memberId": "owner", "requestId": "drill",
            "title": "Restore drill", "description": "Restore the orders.", "kind": "security",
            "isExercise": true, "severity": "low", "detectedAt": "2026-12-01T10:00:00Z",
            "ownerMemberId": "owner",
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{drill}");
    let drill_path = format!(
        "/api/incidents/{}/exercise",
        drill["incident"]["id"].as_str().unwrap()
    );
    for (request, process, expected) in [
        ("theirs", &foreign["id"], StatusCode::NOT_FOUND),
        ("ours", &page["records"][0]["id"], StatusCode::OK),
    ] {
        let (status, answer) = put(
            &app,
            &drill_path,
            &owner,
            json!({
                "workspaceId": workspace, "memberId": "owner", "requestId": request,
                "exerciseType": "technical_restore", "processId": process,
                "scenario": "Orders lost", "startedAt": "2026-12-01T10:00:00Z",
                "rtoTargetMinutes": 60, "rtoMeasuredMinutes": 90,
                "expectedUpdatedAt": drill["incident"]["updatedAt"],
            }),
        )
        .await;
        assert_eq!(status, expected, "{answer}");
    }
    let (_, page) = get(&app, &list, &owner).await;
    assert_eq!(
        page["records"][0]["exercises"][0]["recoveryTimeMinutes"],
        90
    );

    let cadence = "/api/governance/cadence";
    let input = |days: i32, expected: Value| {
        json!({
            "workspaceId": workspace, "memberId": "owner", "effectivenessCheckDays": days,
            "expectedUpdatedAt": expected,
        })
    };
    let (status, set) = put(&app, cadence, &owner, input(30, Value::Null)).await;
    assert_eq!(status, StatusCode::OK, "{set}");
    let (status, refused) = put(&app, cadence, &owner, input(60, Value::Null)).await;
    assert_eq!(status, StatusCode::CONFLICT, "{refused}");
    assert_eq!(refused["error"], "revision_changed");
    let read = set["cadence"]["updatedAt"].clone();
    let (status, set) = put(&app, cadence, &owner, input(60, read)).await;
    assert_eq!(status, StatusCode::OK, "{set}");
    assert_eq!(set["cadence"]["effectivenessCheckDays"], 60);
}
