use std::path::Path;

use axum::{
    Router,
    body::{Body, to_bytes},
    http::{Request, StatusCode, header},
};
use serde_json::{Value, json};
use sqlx::PgPool;
use tower::ServiceExt;

use super::*;
use crate::access::AccessPolicy;

const ORIGIN: &str = "http://127.0.0.1:3000";
const FINDINGS: &str = "/api/external-findings";

async fn request(
    app: &Router,
    path: &str,
    cookie: Option<&str>,
    origin: &str,
    payload: Option<Value>,
) -> axum::response::Response {
    let mut builder = match payload {
        Some(_) => Request::post(path)
            .header(header::ORIGIN, origin)
            .header(header::CONTENT_TYPE, "application/json"),
        None => Request::get(path),
    };
    if let Some(cookie) = cookie {
        builder = builder.header(header::COOKIE, cookie);
    }
    let body = payload.map_or_else(Body::empty, |value| Body::from(value.to_string()));
    app.clone()
        .oneshot(builder.body(body).unwrap())
        .await
        .unwrap()
}

async fn call(
    app: &Router,
    path: &str,
    cookie: &str,
    payload: Option<Value>,
) -> (StatusCode, Value) {
    let response = request(app, path, Some(cookie), ORIGIN, payload).await;
    assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
    let status = response.status();
    let bytes = to_bytes(response.into_body(), 128 * 1024).await.unwrap();
    (status, serde_json::from_slice(&bytes).unwrap())
}

async fn sign_in(
    app: &Router,
    pool: &PgPool,
    workspace: &str,
    member: &str,
    role: Role,
    check: Option<&str>,
) -> String {
    let code = crate::members::codes::issue_code(pool, workspace, member, role, check)
        .await
        .unwrap();
    let response = request(
        app,
        "/api/session",
        None,
        ORIGIN,
        Some(json!({ "code": code })),
    )
    .await;
    assert_eq!(response.status(), StatusCode::NO_CONTENT);
    response.headers()[header::SET_COOKIE]
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_owned()
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn external_findings_preserve_assigned_tester_reports_and_retest_history() {
    let pool = PgPool::connect(
        &std::env::var("OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL").unwrap(),
    )
    .await
    .unwrap();
    open_compliance_migrations::MIGRATOR
        .run(&pool)
        .await
        .unwrap();
    let workspace = access::random_token().unwrap();
    let other_workspace = access::random_token().unwrap();
    let state = AppState {
        pool: pool.clone(),
        evidence_store: None,
        access: AccessPolicy::new(ORIGIN, false, false).unwrap(),
        oidc: None,
        github: None,
    };
    let app = crate::app(state.clone(), Path::new("unused"));
    let operator = sign_in(&app, &pool, &workspace, "operator", Role::Operator, None).await;
    let owner = sign_in(&app, &pool, &workspace, "owner", Role::Operator, None).await;
    let tester = sign_in(&app, &pool, &workspace, "tester", Role::Tester, None).await;
    let other_tester = sign_in(&app, &pool, &workspace, "other-tester", Role::Tester, None).await;
    let foreign = sign_in(
        &app,
        &pool,
        &other_workspace,
        "operator",
        Role::Operator,
        None,
    )
    .await;
    sign_in(
        &app,
        &pool,
        &other_workspace,
        "foreign-tester",
        Role::Tester,
        None,
    )
    .await;
    sqlx::query(
        "INSERT INTO checks (workspace_id, id, title, description, repository, checked_at, status, rule)
         VALUES ($1, 'private', 'Private control', 'Synthetic', 'example/private', now(), 'passed', 'Synthetic')",
    )
    .bind(&workspace).execute(&pool).await.unwrap();
    let auditor = sign_in(
        &app,
        &pool,
        &workspace,
        "auditor",
        Role::Reviewer,
        Some("private"),
    )
    .await;

    assert_eq!(
        request(&app, FINDINGS, None, ORIGIN, None).await.status(),
        StatusCode::UNAUTHORIZED
    );
    let demo = crate::app(
        AppState {
            access: AccessPolicy::new(ORIGIN, true, true).unwrap(),
            ..state
        },
        Path::new("unused"),
    );
    assert_eq!(
        request(&demo, FINDINGS, None, ORIGIN, None).await.status(),
        StatusCode::NOT_FOUND
    );
    let create = json!({
        "workspaceId": workspace, "memberId": "operator", "requestId": "finding-1",
        "title": "Synthetic review sample", "scope": "Authorized test scope",
        "testerMemberId": "tester", "remediationOwnerMemberId": "owner"
    });
    assert_eq!(
        request(
            &app,
            FINDINGS,
            Some(&operator),
            "https://other.example",
            Some(create.clone())
        )
        .await
        .status(),
        StatusCode::FORBIDDEN,
    );
    let mut invalid_roles = create.clone();
    invalid_roles["testerMemberId"] = json!("foreign-tester");
    let missing = (StatusCode::NOT_FOUND, json!({"error":"not_found"}));
    assert_eq!(
        call(&app, FINDINGS, &operator, Some(invalid_roles)).await,
        missing
    );
    let wrong_role = (StatusCode::FORBIDDEN, json!({"error":"role_not_allowed"}));
    assert_eq!(
        call(&app, FINDINGS, &tester, Some(create.clone())).await,
        wrong_role
    );
    let (left, right) = tokio::join!(
        call(&app, FINDINGS, &operator, Some(create.clone())),
        call(&app, FINDINGS, &operator, Some(create.clone())),
    );
    let (new, retry) = if left.0 == StatusCode::CREATED {
        (left, right)
    } else {
        (right, left)
    };
    assert_eq!(new.0, StatusCode::CREATED, "{}", new.1);
    assert_eq!(retry, (StatusCode::OK, new.1.clone()));
    let finding = new.1;
    assert_eq!(finding["createdByMemberId"], "operator");
    assert_eq!(finding["testerMemberId"], "tester");
    assert_eq!(finding["remediationOwnerMemberId"], "owner");
    assert!(finding["createdAt"].is_string());
    let mut conflicting = create.clone();
    conflicting["title"] = json!("Changed request");
    assert_eq!(
        call(&app, FINDINGS, &operator, Some(conflicting)).await.0,
        StatusCode::CONFLICT
    );
    let id = finding["id"].as_str().unwrap().to_owned();
    let detail = format!("{FINDINGS}/{id}");
    let reports = format!("{detail}/reports");
    for (cookie, refused) in [
        (&auditor, &wrong_role),
        (&foreign, &missing),
        (&other_tester, &missing),
    ] {
        assert_eq!(call(&app, &detail, cookie, None).await, *refused);
    }
    assert_eq!(
        call(&app, FINDINGS, &tester, None).await.1["findings"],
        crate::people::without_status(&json!([finding]))
    );
    assert_eq!(
        call(&app, FINDINGS, &operator, None).await.1["findings"][0]["latestOutcome"],
        Value::Null
    );
    assert_eq!(
        call(&app, FINDINGS, &other_tester, None).await.1["findings"],
        json!([])
    );

    let mut original = json!({
        "workspaceId": workspace, "memberId": "tester", "requestId": "external-report-1",
        "assessedOn": "2026-01-10", "documentReference": "report-1.pdf",
        "documentDigest": format!("sha256:{}", "a".repeat(64)),
        "summary": "Synthetic finding", "outcome": "finding_confirmed"
    });
    let mut retest = original.clone();
    retest["requestId"] = json!("external-retest-1");
    retest["assessedOn"] = json!("2026-01-20");
    retest["documentReference"] = json!("retest-1.pdf");
    retest["documentDigest"] = json!(format!("sha256:{}", "b".repeat(64)));
    retest["outcome"] = json!("resolved");
    assert_eq!(
        call(&app, &reports, &tester, Some(retest.clone())).await,
        (
            StatusCode::CONFLICT,
            json!({"error":"original_report_required"})
        )
    );
    assert_eq!(
        call(&app, &reports, &operator, Some(original.clone())).await,
        wrong_role
    );
    original["memberId"] = json!("other-tester");
    assert_eq!(
        call(&app, &reports, &other_tester, Some(original.clone())).await,
        missing
    );
    original["memberId"] = json!("tester");
    let (left, right) = tokio::join!(
        call(&app, &reports, &tester, Some(original.clone())),
        call(&app, &reports, &tester, Some(original.clone())),
    );
    let (new, retry) = if left.0 == StatusCode::CREATED {
        (left, right)
    } else {
        (right, left)
    };
    assert_eq!(new.0, StatusCode::CREATED, "{}", new.1);
    assert_eq!(retry, (StatusCode::OK, new.1.clone()));
    let report = new.1;
    assert_eq!(
        call(&app, FINDINGS, &operator, None).await.1["findings"][0]["latestOutcome"],
        "finding_confirmed"
    );
    let (status, later) = call(&app, &reports, &tester, Some(retest.clone())).await;
    assert_eq!(status, StatusCode::CREATED, "{later}");
    assert_eq!(
        call(&app, FINDINGS, &operator, None).await.1["findings"][0]["latestOutcome"],
        "resolved"
    );
    assert_eq!(later["findingId"], id);
    assert_ne!(report["id"], later["id"]);
    assert_eq!(report["recordedByMemberId"], "tester");
    assert_eq!(report["assessedOn"], "2026-01-10");
    assert_eq!(later["assessedOn"], "2026-01-20");
    assert_eq!(later["revisionNumber"], 2);
    assert_eq!(
        call(&app, &reports, &tester, Some(original)).await,
        (StatusCode::OK, report.clone())
    );
    retest["requestId"] = json!("earlier-retest");
    retest["assessedOn"] = json!("2026-01-09");
    assert_eq!(
        call(&app, &reports, &tester, Some(retest)).await,
        (
            StatusCode::CONFLICT,
            json!({"error":"retest_precedes_prior_assessment"})
        )
    );
    assert_eq!(
        crate::people::without_status(&call(&app, &detail, &owner, None).await.1["reports"]),
        crate::people::without_status(&json!([later, report]))
    );

    assert_eq!(
        call(&app, "/api/check-summaries", &tester, None).await.1["checks"],
        json!([])
    );
    for path in ["/api/checks/private/export", "/api/checks/private/bundle"] {
        assert_eq!(
            call(&app, path, &tester, Some(json!({"workspaceId": workspace}))).await,
            missing
        );
    }
    assert_eq!(
        call(&app, "/api/checks/private/review", &tester, None).await,
        wrong_role
    );
    let revision = format!(
        "/api/checks/private/review/revisions/sha256:{}",
        "a".repeat(64)
    );
    assert_eq!(call(&app, &revision, &tester, None).await, wrong_role);
    assert_eq!(
        call(&app, "/api/check-summaries", &auditor, None).await.1["checks"][0]["id"],
        "private"
    );

    crate::members::codes::revoke(&pool, &workspace, "tester")
        .await
        .unwrap();
    assert_eq!(
        call(&app, &detail, &tester, None).await.0,
        StatusCode::UNAUTHORIZED
    );
    let reissued = sign_in(&app, &pool, &workspace, "tester", Role::Tester, None).await;
    assert_eq!(call(&app, &detail, &reissued, None).await, missing);
    assert_eq!(
        call(&app, FINDINGS, &reissued, None).await.1["findings"],
        json!([])
    );
    let mut expected_replay = finding.clone();
    expected_replay["latestOutcome"] = json!("resolved");
    assert_eq!(
        call(&app, FINDINGS, &operator, Some(create)).await,
        (StatusCode::OK, expected_replay)
    );
    assert_eq!(call(&app, &detail, &reissued, None).await, missing);

    let events: Vec<String> = sqlx::query_scalar(
        "SELECT kind FROM access_events WHERE workspace_id = $1 AND external_finding_id = $2 AND
         kind IN ('external_finding_created', 'external_report_recorded') ORDER BY id",
    )
    .bind(&workspace)
    .bind(&id)
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(
        events,
        [
            "external_finding_created",
            "external_report_recorded",
            "external_report_recorded"
        ]
    );

    sqlx::query(
        "INSERT INTO external_finding_reports
            (workspace_id, finding_id, revision_number, recorded_by_member_id, request_id, assessed_on,
             document_reference, document_digest, summary, outcome)
         SELECT $1, $2, n, 'tester', 'fixture-' || n, DATE '2026-01-20', 'retest.pdf',
                'sha256:' || repeat('c', 64), 'Synthetic retained retest', 'inconclusive'
         FROM generate_series(3, 52) n",
    )
    .bind(&workspace)
    .bind(&id)
    .execute(&pool)
    .await
    .unwrap();
    let (status, newest) = call(&app, &detail, &owner, None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(newest["reports"].as_array().unwrap().len(), 50);
    assert_eq!(newest["reports"][0]["revisionNumber"], 52);
    assert_eq!(newest["nextBeforeRevision"], 3);
    let older_path = format!("{detail}?beforeRevision={}", newest["nextBeforeRevision"]);
    let (status, older) = call(&app, &older_path, &owner, None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        crate::people::without_status(&older["reports"]),
        crate::people::without_status(&json!([later, report]))
    );
    assert!(older["nextBeforeRevision"].is_null());
    assert_eq!(call(&app, &older_path, &reissued, None).await, missing);
    assert_eq!(
        call(&app, &format!("{detail}?beforeRevision=0"), &owner, None).await,
        (StatusCode::BAD_REQUEST, json!({"error":"invalid_request"}))
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn external_finding_create_replay_projects_latest_outcome_after_report() {
    let pool = PgPool::connect(
        &std::env::var("OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL").unwrap(),
    )
    .await
    .unwrap();
    open_compliance_migrations::MIGRATOR
        .run(&pool)
        .await
        .unwrap();
    let workspace = access::random_token().unwrap();
    let state = AppState {
        pool: pool.clone(),
        evidence_store: None,
        access: AccessPolicy::new(ORIGIN, false, false).unwrap(),
        oidc: None,
        github: None,
    };
    let app = crate::app(state, Path::new("unused"));
    let operator = sign_in(&app, &pool, &workspace, "operator", Role::Operator, None).await;
    sign_in(&app, &pool, &workspace, "owner", Role::Operator, None).await;
    let tester = sign_in(&app, &pool, &workspace, "tester", Role::Tester, None).await;

    let create = json!({
        "workspaceId": workspace,
        "memberId": "operator",
        "requestId": "finding-replay-outcome",
        "title": "Synthetic TLS cipher finding",
        "scope": "Public payment gateway",
        "testerMemberId": "tester",
        "remediationOwnerMemberId": "owner"
    });
    let (status, created) = call(&app, FINDINGS, &operator, Some(create.clone())).await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    assert!(created.get("latestOutcome").is_none());

    let id = created["id"].as_str().unwrap().to_owned();
    let detail = format!("{FINDINGS}/{id}");
    let reports = format!("{detail}/reports");

    let original = json!({
        "workspaceId": workspace,
        "memberId": "tester",
        "requestId": "replay-report-1",
        "assessedOn": "2026-02-10",
        "documentReference": "tls-original.pdf",
        "documentDigest": format!("sha256:{}", "d".repeat(64)),
        "summary": "Legacy cipher enabled",
        "outcome": "finding_confirmed"
    });
    let (status, _) = call(&app, &reports, &tester, Some(original)).await;
    assert_eq!(status, StatusCode::CREATED);

    let (status, replayed) = call(&app, FINDINGS, &operator, Some(create.clone())).await;
    assert_eq!(status, StatusCode::OK, "{replayed}");
    assert_eq!(replayed["id"], id);
    assert_eq!(replayed["latestOutcome"], "finding_confirmed");
    assert_eq!(
        replayed["latestOutcome"],
        call(&app, &detail, &operator, None).await.1["latestOutcome"]
    );

    let retest = json!({
        "workspaceId": workspace,
        "memberId": "tester",
        "requestId": "replay-report-2",
        "assessedOn": "2026-02-18",
        "documentReference": "tls-retest.pdf",
        "documentDigest": format!("sha256:{}", "e".repeat(64)),
        "summary": "Legacy cipher removed",
        "outcome": "resolved"
    });
    let (status, _) = call(&app, &reports, &tester, Some(retest)).await;
    assert_eq!(status, StatusCode::CREATED);

    let (left, right) = tokio::join!(
        call(&app, FINDINGS, &operator, Some(create.clone())),
        call(&app, FINDINGS, &operator, Some(create)),
    );
    for (replay_status, body) in [left, right] {
        assert_eq!(replay_status, StatusCode::OK, "{body}");
        assert_eq!(body["id"], id);
        assert_eq!(body["latestOutcome"], "resolved");
    }
    assert_eq!(
        call(&app, FINDINGS, &operator, None).await.1["findings"][0]["latestOutcome"],
        "resolved"
    );
}
