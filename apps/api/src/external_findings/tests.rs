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
    let pool = crate::test_support::connect_and_migrate_env(
        "OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL",
    )
    .await;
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
    let templates = format!("{FINDINGS}/message-templates");
    let template = json!({
        "workspaceId": workspace, "memberId": "operator", "requestId": "reply-one",
        "title": "Scope confirmation", "message": "Please confirm the scope."
    });
    assert_eq!(
        call(&app, &templates, &auditor, Some(template.clone()))
            .await
            .0,
        StatusCode::FORBIDDEN
    );
    let (status, saved) = call(&app, &templates, &operator, Some(template.clone())).await;
    assert_eq!(status, StatusCode::CREATED);
    assert_eq!(
        call(&app, &templates, &operator, Some(template.clone())).await,
        (StatusCode::OK, saved.clone())
    );
    assert_eq!(
        call(&app, &templates, &auditor, None).await,
        (StatusCode::OK, json!([saved]))
    );
    assert_eq!(
        call(&app, &templates, &foreign, None).await,
        (StatusCode::OK, json!([]))
    );

    let item = format!("{templates}/{}", saved["id"].as_str().unwrap());
    let mut change = template.clone();
    change["requestId"] = json!("reply-two");
    change["revision"] = json!(1);
    change["message"] = json!("Please confirm the new scope.");
    assert_eq!(
        call(&app, &templates, &operator, Some(change.clone()))
            .await
            .0,
        StatusCode::BAD_REQUEST
    );
    let mut foreign_change = change.clone();
    foreign_change["workspaceId"] = json!(other_workspace);
    for method in ["PUT", "DELETE"] {
        let send = |path: String, cookie: &str, body: &Value| {
            app.clone().oneshot(
                Request::builder()
                    .method(method)
                    .uri(path)
                    .header(header::ORIGIN, ORIGIN)
                    .header(header::CONTENT_TYPE, "application/json")
                    .header(header::COOKIE, cookie)
                    .body(Body::from(body.to_string()))
                    .unwrap(),
            )
        };
        assert_eq!(
            send(item.clone(), &auditor, &change)
                .await
                .unwrap()
                .status(),
            StatusCode::FORBIDDEN
        );
        for path in [item.clone(), format!("{templates}/missing")] {
            let response = send(path, &foreign, &foreign_change).await.unwrap();
            assert_eq!(response.status(), StatusCode::NOT_FOUND);
            assert_eq!(
                to_bytes(response.into_body(), 1024).await.unwrap(),
                r#"{"error":"not_found"}"#
            );
        }
    }
    let (status, updated) = edit(&app, &item, &operator, change.clone()).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(updated["revision"], 2);
    assert_eq!(updated["message"], change["message"]);
    assert_eq!(
        edit(&app, &item, &operator, change.clone()).await.0,
        StatusCode::CONFLICT
    );
    for (revision, expected) in [(1, StatusCode::CONFLICT), (2, StatusCode::NO_CONTENT)] {
        change["revision"] = json!(revision);
        let response = app
            .clone()
            .oneshot(
                Request::delete(&item)
                    .header(header::ORIGIN, ORIGIN)
                    .header(header::CONTENT_TYPE, "application/json")
                    .header(header::COOKIE, &operator)
                    .body(Body::from(change.to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), expected);
    }
    assert_eq!(
        call(&app, &templates, &operator, Some(template)).await.0,
        StatusCode::CONFLICT
    );
    assert_eq!(call(&app, &templates, &auditor, None).await.1, json!([]));
    let events: i64 = sqlx::query_scalar("SELECT count(*) FROM access_events WHERE workspace_id = $1 AND member_id = 'operator' AND kind LIKE 'finding_template_%'")
        .bind(&workspace).fetch_one(&pool).await.unwrap();
    assert_eq!(events, 3);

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
    let mut regression = create.clone();
    regression["regressionOf"] = json!(id);
    regression["testerMemberId"] = json!("other-tester");
    regression["requestId"] = json!("recurring");
    assert_eq!(
        call(&app, FINDINGS, &operator, Some(regression.clone()))
            .await
            .0,
        StatusCode::BAD_REQUEST
    );
    let mut malformed = regression.clone();
    malformed["regressionOf"] = json!("\0");
    assert_eq!(
        call(&app, FINDINGS, &operator, Some(malformed)).await.0,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        call(&app, FINDINGS, &tester, Some(regression.clone()))
            .await
            .0,
        StatusCode::FORBIDDEN
    );
    let mut foreign_regression = regression.clone();
    foreign_regression["workspaceId"] = json!(other_workspace);
    foreign_regression["testerMemberId"] = json!("foreign-tester");
    foreign_regression["remediationOwnerMemberId"] = json!("operator");
    let mut absent = foreign_regression.clone();
    absent["regressionOf"] = json!("missing");
    assert_eq!(
        call(&app, FINDINGS, &foreign, Some(foreign_regression)).await,
        missing
    );
    assert_eq!(call(&app, FINDINGS, &foreign, Some(absent)).await, missing);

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

    let (status, child) = call(&app, FINDINGS, &operator, Some(regression.clone())).await;
    assert_eq!(status, StatusCode::CREATED, "{child}");
    assert_eq!(
        call(&app, FINDINGS, &operator, Some(regression.clone())).await,
        (StatusCode::OK, child.clone())
    );
    regression["regressionOf"] = Value::Null;
    assert_eq!(
        call(&app, FINDINGS, &operator, Some(regression)).await.0,
        StatusCode::CONFLICT
    );
    let child_path = format!("{FINDINGS}/{}", child["id"].as_str().unwrap());
    let earlier = call(&app, &child_path, &operator, None).await.1;
    assert_eq!(earlier["recurrences"][0]["id"], id);
    assert_eq!(earlier["recurrences"][0]["earlier"], true);
    assert_eq!(
        call(&app, &detail, &operator, None).await.1["recurrences"][0]["id"],
        child["id"]
    );
    for (path, cookie) in [(&child_path, &other_tester), (&detail, &tester)] {
        let (status, visible) = call(&app, path, cookie, None).await;
        assert_eq!(status, StatusCode::OK);
        assert!(visible.get("recurrences").is_none());
        assert!(visible.get("regressionOf").is_none());
    }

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
    let pool = crate::test_support::connect_and_migrate_env(
        "OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL",
    )
    .await;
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

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn external_findings_list_filters_search_and_status_across_pages() {
    let pool = crate::test_support::connect_and_migrate_env(
        "OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL",
    )
    .await;
    let workspace = access::random_token().unwrap();
    let other_workspace = access::random_token().unwrap();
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
    let other_tester = sign_in(&app, &pool, &workspace, "other-tester", Role::Tester, None).await;
    sign_in(
        &app,
        &pool,
        &other_workspace,
        "operator",
        Role::Operator,
        None,
    )
    .await;

    // Seed 52 findings in `workspace` (ordered lexicographically by id: f-001 .. f-052) so f-051
    // and f-052 sit on page 2 (PAGE_SIZE = 50), plus a matching finding in `other_workspace`.
    for i in 1..=52 {
        let id = format!("f-{i:03}");
        let (title, scope) = match i {
            51 => ("Critical SSRF in webhook relay", "Edge egress filter"),
            52 => ("Legacy TLS cipher", "Unique scope token QUX-99"),
            _ => ("Routine external finding", "General external perimeter"),
        };
        sqlx::query(
            "INSERT INTO external_findings
                (workspace_id, id, created_by_member_id, request_id, title, scope,
                 tester_member_id, remediation_owner_member_id)
             VALUES ($1, $2, 'operator', $2, $3, $4, 'tester', 'owner')",
        )
        .bind(&workspace)
        .bind(&id)
        .bind(title)
        .bind(scope)
        .execute(&pool)
        .await
        .unwrap();
    }
    // Assign only page-2 finding f-051 to `tester`.
    sqlx::query(
        "INSERT INTO external_finding_assignments (workspace_id, finding_id, member_id)
         VALUES ($1, 'f-051', 'tester')",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();
    // Foreign workspace finding with matching title and resolved status must never appear or count.
    sqlx::query(
        "INSERT INTO external_findings
            (workspace_id, id, created_by_member_id, request_id, title, scope,
             tester_member_id, remediation_owner_member_id)
         VALUES ($1, 'foreign-ssrf', 'operator', 'foreign-ssrf',
                 'Critical SSRF in webhook relay', 'Foreign perimeter', 'tester', 'owner')",
    )
    .bind(&other_workspace)
    .execute(&pool)
    .await
    .unwrap();

    let insert_report = |ws: String, finding_id: &'static str, rev: i32, outcome: &'static str| {
        let pool = pool.clone();
        async move {
            sqlx::query(
                "INSERT INTO external_finding_reports
                    (workspace_id, finding_id, revision_number, recorded_by_member_id, request_id,
                     assessed_on, document_reference, document_digest, summary, outcome)
                 VALUES ($1, $2, $3, 'tester', $4, DATE '2026-02-01' + $3, 'report.pdf',
                         'sha256:' || repeat('a', 64), 'Synthetic report', $5::external_report_outcome)",
            )
            .bind(ws)
            .bind(finding_id)
            .bind(rev)
            .bind(format!("rpt-{finding_id}-{rev}"))
            .bind(outcome)
            .execute(&pool)
            .await
            .unwrap();
        }
    };
    // f-002 -> still_open, f-003 -> inconclusive, f-051 -> resolved (rev 2), f-052 -> finding_confirmed.
    insert_report(workspace.clone(), "f-002", 1, "finding_confirmed").await;
    insert_report(workspace.clone(), "f-002", 2, "still_open").await;
    insert_report(workspace.clone(), "f-003", 1, "finding_confirmed").await;
    insert_report(workspace.clone(), "f-003", 2, "inconclusive").await;
    insert_report(workspace.clone(), "f-051", 1, "finding_confirmed").await;
    insert_report(workspace.clone(), "f-051", 2, "resolved").await;
    insert_report(workspace.clone(), "f-052", 1, "finding_confirmed").await;
    insert_report(
        other_workspace.clone(),
        "foreign-ssrf",
        1,
        "finding_confirmed",
    )
    .await;
    insert_report(other_workspace.clone(), "foreign-ssrf", 2, "resolved").await;

    let ids_of = |body: &Value| -> Vec<String> {
        body["findings"]
            .as_array()
            .unwrap()
            .iter()
            .map(|row| row["id"].as_str().unwrap().to_owned())
            .collect()
    };

    // Unfiltered page 1 returns 50 rows, total 52, nextAfter f-050.
    let (status, page1) = call(&app, FINDINGS, &operator, None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(page1["findings"].as_array().unwrap().len(), 50);
    assert_eq!(page1["total"], 52);
    assert_eq!(page1["nextAfter"], "f-050");

    // Case-insensitive title search finds page-2 match directly without leaking foreign workspace.
    let (status, ssrf) = call(&app, &format!("{FINDINGS}?q=ssrf"), &operator, None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(ids_of(&ssrf), ["f-051"]);
    assert_eq!(ssrf["total"], 1);
    assert!(ssrf["nextAfter"].is_null());

    // Case-insensitive scope search finds page-2 match directly.
    let (status, scope_hit) = call(&app, &format!("{FINDINGS}?q=qux-99"), &operator, None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(ids_of(&scope_hit), ["f-052"]);
    assert_eq!(scope_hit["total"], 1);
    assert!(scope_hit["nextAfter"].is_null());

    // Status filter uses latest outcome only: resolved -> f-051; finding_confirmed -> f-052 only.
    let (status, resolved) = call(
        &app,
        &format!("{FINDINGS}?status=resolved"),
        &operator,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(ids_of(&resolved), ["f-051"]);
    assert_eq!(resolved["total"], 1);
    assert!(resolved["nextAfter"].is_null());

    let (status, confirmed) = call(
        &app,
        &format!("{FINDINGS}?status=finding_confirmed"),
        &operator,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(ids_of(&confirmed), ["f-052"]);
    assert_eq!(confirmed["total"], 1);

    // awaiting_report matches findings with no recorded reports (48 rows).
    let (status, awaiting) = call(
        &app,
        &format!("{FINDINGS}?status=awaiting_report"),
        &operator,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(awaiting["findings"].as_array().unwrap().len(), 48);
    assert_eq!(awaiting["total"], 48);
    assert!(awaiting["nextAfter"].is_null());

    // Comma-separated multi-status and combined q + status filters.
    let (status, multi) = call(
        &app,
        &format!("{FINDINGS}?status=resolved,inconclusive"),
        &operator,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(ids_of(&multi), ["f-003", "f-051"]);
    assert_eq!(multi["total"], 2);

    let (status, combined) = call(
        &app,
        &format!("{FINDINGS}?q=tls&status=finding_confirmed"),
        &operator,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(ids_of(&combined), ["f-052"]);
    assert_eq!(combined["total"], 1);

    // Pagination stays scoped to the filtered result set (51 matches across 2 pages).
    let non_resolved = "awaiting_report,finding_confirmed,still_open,inconclusive";
    let (status, filtered_p1) = call(
        &app,
        &format!("{FINDINGS}?status={non_resolved}"),
        &operator,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(filtered_p1["findings"].as_array().unwrap().len(), 50);
    assert_eq!(filtered_p1["total"], 51);
    let cursor = filtered_p1["nextAfter"].as_str().unwrap();
    let (status, filtered_p2) = call(
        &app,
        &format!("{FINDINGS}?status={non_resolved}&after={cursor}"),
        &operator,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(ids_of(&filtered_p2), ["f-052"]);
    assert_eq!(filtered_p2["total"], 51);
    assert!(filtered_p2["nextAfter"].is_null());

    // LIKE metacharacters are matched literally, not as wildcards.
    let (status, literal_pct) = call(&app, &format!("{FINDINGS}?q=%25"), &operator, None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(ids_of(&literal_pct), Vec::<String>::new());
    assert_eq!(literal_pct["total"], 0);

    // Tester visibility boundary is enforced on both rows and total.
    let (status, tester_hit) = call(
        &app,
        &format!("{FINDINGS}?q=ssrf&status=resolved"),
        &tester,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(ids_of(&tester_hit), ["f-051"]);
    assert_eq!(tester_hit["total"], 1);
    assert_eq!(tester_hit["access"]["workspaceId"], workspace);
    assert_eq!(tester_hit["access"]["memberId"], "tester");

    let (status, tester_unassigned) =
        call(&app, &format!("{FINDINGS}?q=qux-99"), &tester, None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(ids_of(&tester_unassigned), Vec::<String>::new());
    assert_eq!(tester_unassigned["total"], 0);

    let (status, other_tester_res) =
        call(&app, &format!("{FINDINGS}?q=ssrf"), &other_tester, None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(ids_of(&other_tester_res), Vec::<String>::new());
    assert_eq!(other_tester_res["total"], 0);

    // Searching does not count as viewing a finding. Opening the result does.
    let reads = "SELECT external_finding_id FROM access_events
                 WHERE workspace_id = $1 AND kind = 'external_finding_read'";
    let before = sqlx::query_scalar::<_, Option<String>>(reads)
        .bind(&workspace)
        .fetch_all(&pool)
        .await
        .unwrap();
    assert!(before.is_empty());
    let (status, _) = call(&app, &format!("{FINDINGS}/f-051"), &tester, None).await;
    assert_eq!(status, StatusCode::OK);
    let after = sqlx::query_scalar::<_, Option<String>>(reads)
        .bind(&workspace)
        .fetch_all(&pool)
        .await
        .unwrap();
    assert_eq!(after, [Some("f-051".to_owned())]);

    // Invalid filter queries return 400 invalid_request.
    let too_long_q = "a".repeat(161);
    for bad_query in [
        "status=unknown_status",
        "status=resolved,",
        "q=abc%00def",
        "unknown=1",
    ] {
        assert_eq!(
            call(&app, &format!("{FINDINGS}?{bad_query}"), &operator, None).await,
            (StatusCode::BAD_REQUEST, json!({"error": "invalid_request"})),
            "expected 400 for {bad_query}"
        );
    }
    assert_eq!(
        call(&app, &format!("{FINDINGS}?q={too_long_q}"), &operator, None).await,
        (StatusCode::BAD_REQUEST, json!({"error": "invalid_request"})),
    );
}

async fn put(
    app: &Router,
    path: &str,
    cookie: &str,
    payload: Value,
) -> (StatusCode, axum::body::Bytes) {
    let response = app
        .clone()
        .oneshot(
            Request::put(path)
                .header(header::ORIGIN, ORIGIN)
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::COOKIE, cookie)
                .body(Body::from(payload.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    let status = response.status();
    (
        status,
        to_bytes(response.into_body(), 128 * 1024).await.unwrap(),
    )
}

async fn edit(app: &Router, path: &str, cookie: &str, payload: Value) -> (StatusCode, Value) {
    let (status, bytes) = put(app, path, cookie, payload).await;
    (status, serde_json::from_slice(&bytes).unwrap())
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn an_operator_edits_title_and_scope_until_the_first_report_and_its_people_at_any_time() {
    let pool = crate::test_support::connect_and_migrate_env(
        "OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL",
    )
    .await;
    let workspace = access::random_token().unwrap();
    let other_workspace = access::random_token().unwrap();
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
    sign_in(&app, &pool, &workspace, "next-owner", Role::Operator, None).await;
    let tester = sign_in(&app, &pool, &workspace, "tester", Role::Tester, None).await;
    let next_tester = sign_in(&app, &pool, &workspace, "next-tester", Role::Tester, None).await;
    sign_in(&app, &pool, &workspace, "last-tester", Role::Tester, None).await;
    let foreign = sign_in(
        &app,
        &pool,
        &other_workspace,
        "operator",
        Role::Operator,
        None,
    )
    .await;
    let (status, finding) = call(
        &app,
        FINDINGS,
        &operator,
        Some(json!({
            "workspaceId": workspace, "memberId": "operator", "requestId": "edited-finding",
            "title": "Synthetic login sample", "scope": "Authorized login scope",
            "testerMemberId": "tester", "remediationOwnerMemberId": "owner"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{finding}");
    let id = finding["id"].as_str().unwrap().to_owned();
    let detail = format!("{FINDINGS}/{id}");
    let body = |request: &str, fields: Value| {
        let mut payload = json!({
            "workspaceId": workspace, "memberId": "operator", "requestId": request,
        });
        payload
            .as_object_mut()
            .unwrap()
            .extend(fields.as_object().unwrap().clone());
        payload
    };

    // A tester, who reads the finding, may not edit it.
    let mut as_tester = body("tester-edit", json!({"title": "Renamed by tester"}));
    as_tester["memberId"] = json!("tester");
    assert_eq!(
        edit(&app, &detail, &tester, as_tester).await,
        (StatusCode::FORBIDDEN, json!({"error": "role_not_allowed"}))
    );

    // Another workspace's finding answers exactly like a finding that does not exist.
    let mut as_foreign = body("foreign-edit", json!({"title": "Renamed elsewhere"}));
    as_foreign["workspaceId"] = json!(other_workspace);
    let (foreign_status, foreign_body) = put(&app, &detail, &foreign, as_foreign.clone()).await;
    let (missing_status, missing_body) = put(
        &app,
        &format!("{FINDINGS}/00000000-0000-4000-8000-000000000000"),
        &foreign,
        as_foreign,
    )
    .await;
    assert_eq!(foreign_status, StatusCode::NOT_FOUND);
    assert_eq!(
        (foreign_status, foreign_body),
        (missing_status, missing_body)
    );

    // Nothing to change, or one member as tester and remediation owner, is refused.
    assert_eq!(
        edit(&app, &detail, &operator, body("empty-edit", json!({})))
            .await
            .0,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        edit(
            &app,
            &detail,
            &operator,
            body(
                "operator-as-tester",
                json!({"testerMemberId": "next-owner"})
            )
        )
        .await,
        (StatusCode::NOT_FOUND, json!({"error": "not_found"}))
    );

    // Before the first report, title, scope and tester change; the finding moves to the new tester.
    let first = body(
        "first-edit",
        json!({
            "title": "Synthetic sign-in sample", "scope": "Authorized sign-in scope",
            "testerMemberId": "next-tester"
        }),
    );
    let (status, edited) = edit(&app, &detail, &operator, first.clone()).await;
    assert_eq!(status, StatusCode::OK, "{edited}");
    assert_eq!(edited["title"], "Synthetic sign-in sample");
    assert_eq!(edited["scope"], "Authorized sign-in scope");
    assert_eq!(edited["testerMemberId"], "next-tester");
    assert_eq!(edited["remediationOwnerMemberId"], "owner");
    assert_eq!(
        call(&app, &detail, &next_tester, None).await.0,
        StatusCode::OK
    );
    assert_eq!(
        call(&app, &detail, &tester, None).await,
        (StatusCode::NOT_FOUND, json!({"error": "not_found"}))
    );

    // A retry returns the finding without editing it twice; the same request ID for other values is refused.
    assert_eq!(
        edit(&app, &detail, &operator, first).await,
        (StatusCode::OK, edited.clone())
    );
    assert_eq!(
        edit(
            &app,
            &detail,
            &operator,
            body("first-edit", json!({"title": "Another title"}))
        )
        .await,
        (StatusCode::CONFLICT, json!({"error": "request_id_reused"}))
    );

    // An edit that changes nothing keeps its request ID too, so the same ID with a change is refused, not applied.
    let unchanged = body(
        "unchanged-edit",
        json!({"remediationOwnerMemberId": "owner"}),
    );
    assert_eq!(
        edit(&app, &detail, &operator, unchanged.clone()).await,
        (StatusCode::OK, edited.clone())
    );
    assert_eq!(
        edit(
            &app,
            &detail,
            &operator,
            body(
                "unchanged-edit",
                json!({"remediationOwnerMemberId": "next-owner"})
            )
        )
        .await,
        (StatusCode::CONFLICT, json!({"error": "request_id_reused"}))
    );
    assert_eq!(
        edit(&app, &detail, &operator, unchanged).await,
        (StatusCode::OK, edited.clone())
    );

    // A field is sent with its new value or left out, never null.
    assert_eq!(
        edit(
            &app,
            &detail,
            &operator,
            body(
                "null-edit",
                json!({"title": null, "remediationOwnerMemberId": "next-owner"})
            )
        )
        .await,
        (StatusCode::BAD_REQUEST, json!({"error": "invalid_request"}))
    );

    let (status, report) = call(
        &app,
        &format!("{detail}/reports"),
        &next_tester,
        Some(json!({
            "workspaceId": workspace, "memberId": "next-tester", "requestId": "edited-report",
            "assessedOn": "2026-01-10", "documentReference": "report-1.pdf",
            "documentDigest": format!("sha256:{}", "a".repeat(64)),
            "summary": "Synthetic finding", "outcome": "finding_confirmed"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{report}");

    // Once a report is recorded, title and scope are locked; the people still change.
    for locked in [
        json!({"title": "Renamed after the report"}),
        json!({"scope": "Rescoped after the report"}),
        json!({"title": "Renamed after the report", "testerMemberId": "last-tester"}),
    ] {
        assert_eq!(
            edit(&app, &detail, &operator, body("locked-edit", locked)).await,
            (
                StatusCode::CONFLICT,
                json!({"error": "original_report_already_recorded"})
            )
        );
    }
    let (status, after_report) = edit(
        &app,
        &detail,
        &operator,
        body(
            "people-edit",
            json!({
                "title": "Synthetic sign-in sample",
                "testerMemberId": "last-tester", "remediationOwnerMemberId": "next-owner"
            }),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{after_report}");
    assert_eq!(after_report["title"], "Synthetic sign-in sample");
    assert_eq!(after_report["testerMemberId"], "last-tester");
    assert_eq!(after_report["remediationOwnerMemberId"], "next-owner");
    assert_eq!(after_report["latestOutcome"], "finding_confirmed");

    // The recorded report revision is untouched.
    let (status, details) = call(&app, &detail, &operator, None).await;
    assert_eq!(status, StatusCode::OK);
    let reports = details["reports"].as_array().unwrap();
    assert_eq!(reports.len(), 1);
    assert_eq!(reports[0]["id"], report["id"]);
    assert_eq!(reports[0]["summary"], "Synthetic finding");
    assert_eq!(reports[0]["recordedByMemberId"], "next-tester");

    // Each edit is one history row; an edit that changed something is one activity event too.
    let edits: Vec<(String, String, String, String)> = sqlx::query_as(
        "SELECT title_before, title_after, tester_before, tester_after FROM external_finding_edits
         WHERE workspace_id = $1 AND finding_id = $2 ORDER BY id",
    )
    .bind(&workspace)
    .bind(&id)
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(
        edits,
        [
            (
                "Synthetic login sample".to_owned(),
                "Synthetic sign-in sample".to_owned(),
                "tester".to_owned(),
                "next-tester".to_owned()
            ),
            (
                "Synthetic sign-in sample".to_owned(),
                "Synthetic sign-in sample".to_owned(),
                "next-tester".to_owned(),
                "next-tester".to_owned()
            ),
            (
                "Synthetic sign-in sample".to_owned(),
                "Synthetic sign-in sample".to_owned(),
                "next-tester".to_owned(),
                "last-tester".to_owned()
            ),
        ]
    );
    let events: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM access_events
         WHERE workspace_id = $1 AND external_finding_id = $2 AND kind = 'external_finding_updated'",
    )
    .bind(&workspace)
    .bind(&id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(events, 2);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn a_new_remediation_owner_takes_over_the_open_task_the_previous_owner_held() {
    let pool = crate::test_support::connect_and_migrate_env(
        "OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL",
    )
    .await;
    let workspace = access::random_token().unwrap();
    let other_workspace = access::random_token().unwrap();
    let state = AppState {
        pool: pool.clone(),
        evidence_store: None,
        access: AccessPolicy::new(ORIGIN, false, false).unwrap(),
        oidc: None,
        github: None,
    };
    let app = crate::app(state, Path::new("unused"));
    let operator = sign_in(&app, &pool, &workspace, "operator", Role::Operator, None).await;
    let owner = sign_in(&app, &pool, &workspace, "owner", Role::Operator, None).await;
    let next_owner = sign_in(&app, &pool, &workspace, "next-owner", Role::Operator, None).await;
    sign_in(&app, &pool, &workspace, "third", Role::Operator, None).await;
    // An administrator alone may not own a remediation task.
    sign_in(
        &app,
        &pool,
        &workspace,
        "administrator",
        Role::Operator,
        None,
    )
    .await;
    sqlx::query(
        "UPDATE workspace_members SET presets = ARRAY['administrator']::member_preset[]
         WHERE workspace_id = $1 AND member_id = 'administrator'",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();
    sign_in(&app, &pool, &workspace, "tester", Role::Tester, None).await;
    let foreign = sign_in(
        &app,
        &pool,
        &other_workspace,
        "operator",
        Role::Operator,
        None,
    )
    .await;
    let (status, finding) = call(
        &app,
        FINDINGS,
        &operator,
        Some(json!({
            "workspaceId": workspace, "memberId": "operator", "requestId": "owned-finding",
            "title": "Synthetic open redirect", "scope": "Authorized sign-in scope",
            "testerMemberId": "tester", "remediationOwnerMemberId": "owner"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{finding}");
    let id = finding["id"].as_str().unwrap().to_owned();
    let detail = format!("{FINDINGS}/{id}");
    let (status, task) = call(
        &app,
        "/api/remediations",
        &operator,
        Some(json!({
            "workspaceId": workspace, "memberId": "operator", "requestId": "owned-task",
            "sourceKind": "external_finding", "sourceId": id, "ownerMemberId": "owner",
            "severity": "high"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{task}");
    let task_id = task["id"].as_str().unwrap().to_owned();
    let reown = |request: &str, to: &str| {
        json!({
            "workspaceId": workspace, "memberId": "operator", "requestId": request,
            "remediationOwnerMemberId": to
        })
    };
    let finding_task = || async {
        let (status, page) = call(
            &app,
            &format!("/api/remediations?sourceKind=external_finding&sourceId={id}"),
            &operator,
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{page}");
        assert_eq!(page["tasks"].as_array().unwrap().len(), 1, "{page}");
        page["tasks"][0].clone()
    };
    let lists_task = |work: &Value| {
        [
            "overdue", "dueToday", "dueSoon", "upcoming", "waiting", "noDate",
        ]
        .iter()
        .flat_map(|group| work["groups"][group]["items"].as_array().unwrap().clone())
        .any(|item| item["kind"] == "remediation_task" && item["id"] == json!(task_id))
    };

    // Another workspace's finding answers exactly like a finding that does not exist, and its task stays put.
    let mut as_foreign = reown("foreign-owner", "next-owner");
    as_foreign["workspaceId"] = json!(other_workspace);
    let (foreign_status, foreign_body) = put(&app, &detail, &foreign, as_foreign.clone()).await;
    let (missing_status, missing_body) = put(
        &app,
        &format!("{FINDINGS}/00000000-0000-4000-8000-000000000000"),
        &foreign,
        as_foreign,
    )
    .await;
    assert_eq!(foreign_status, StatusCode::NOT_FOUND);
    assert_eq!(
        (foreign_status, foreign_body),
        (missing_status, missing_body)
    );
    assert_eq!(finding_task().await["owner"]["id"], "owner");

    let assigned_entries = |task: &Value| {
        task["history"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|entry| entry["kind"] == "assigned")
            .count()
    };

    // A new owner who may not own a remediation task leaves it with the owner who holds it.
    let (status, edited) = edit(
        &app,
        &detail,
        &operator,
        reown("to-administrator", "administrator"),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{edited}");
    assert_eq!(edited["remediationOwnerMemberId"], "administrator");
    assert_eq!(finding_task().await["owner"]["id"], "owner");
    // The task left behind follows the next owner change.
    let (status, _) = edit(&app, &detail, &operator, reown("to-next", "next-owner")).await;
    assert_eq!(status, StatusCode::OK);
    let followed = finding_task().await;
    assert_eq!(followed["owner"]["id"], "next-owner", "{followed}");
    assert_eq!(assigned_entries(&followed), 2, "{followed}");

    // A task given directly to another member stays with them when the finding's owner changes.
    let (status, reassigned) = call(
        &app,
        "/api/remediations",
        &operator,
        Some(json!({
            "workspaceId": workspace, "memberId": "operator", "requestId": "direct-task",
            "sourceKind": "external_finding", "sourceId": id, "ownerMemberId": "owner"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{reassigned}");
    let (status, _) = edit(&app, &detail, &operator, reown("to-third", "third")).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(finding_task().await["owner"]["id"], "owner");
    let (status, _) = edit(&app, &detail, &operator, reown("back-to-owner", "owner")).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(assigned_entries(&finding_task().await), 3);

    // The open task moves with its owner, in the task's history and the new owner's work.
    let moves = reown("moves-task", "next-owner");
    let (status, edited) = edit(&app, &detail, &operator, moves.clone()).await;
    assert_eq!(status, StatusCode::OK, "{edited}");
    let moved = finding_task().await;
    assert_eq!(moved["owner"]["id"], "next-owner", "{moved}");
    let history = moved["history"].as_array().unwrap();
    assert_eq!(assigned_entries(&moved), 4, "{moved}");
    let last = history
        .iter()
        .rev()
        .find(|entry| entry["kind"] == "assigned")
        .unwrap();
    assert_eq!(last["actor"]["id"], "operator");
    assert_eq!(last["owner"]["id"], "next-owner");
    let (_, work) = call(&app, "/api/my-work", &next_owner, None).await;
    assert!(lists_task(&work), "{work}");
    let (_, work) = call(&app, "/api/my-work", &owner, None).await;
    assert!(!lists_task(&work), "{work}");
    // Replaying the edit that moved the task returns the finding and records no second assignment.
    let (status, replayed) = edit(&app, &detail, &operator, moves).await;
    assert_eq!(status, StatusCode::OK, "{replayed}");
    assert_eq!(replayed["remediationOwnerMemberId"], "next-owner");
    let after_replay = finding_task().await;
    assert_eq!(after_replay["owner"]["id"], "next-owner");
    assert_eq!(assigned_entries(&after_replay), 4, "{after_replay}");

    // A task whose owner was removed follows the next owner change.
    sqlx::query(
        "UPDATE remediation_tasks SET owner_member_id = NULL WHERE workspace_id = $1 AND id = $2",
    )
    .bind(&workspace)
    .bind(task_id.parse::<i64>().unwrap())
    .execute(&pool)
    .await
    .unwrap();
    let (status, _) = edit(
        &app,
        &detail,
        &operator,
        reown("ownerless-to-third", "third"),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(finding_task().await["owner"]["id"], "third");
    let (status, _) = edit(
        &app,
        &detail,
        &operator,
        reown("third-to-next", "next-owner"),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(finding_task().await["owner"]["id"], "next-owner");

    // A recorded fix waits for verification with the member who recorded it.
    let document: i64 = sqlx::query_scalar(
        "WITH document AS (
             INSERT INTO evidence_documents (workspace_id, title, classification, owner_member_id,
                                             created_by_member_id, request_id)
             VALUES ($1, 'Redirect allow-list', 'internal', 'next-owner', 'next-owner', 'fix-document')
             RETURNING id)
         INSERT INTO evidence_document_versions (workspace_id, document_id, version, content_digest, size_bytes,
                                                 content_type, file_name, uploaded_by_member_id, request_id)
         SELECT $1, id, 1, repeat('a', 64), 10, 'text/plain', 'allow-list.txt', 'next-owner', 'fix-v1'
         FROM document
         RETURNING document_id",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    let (status, fixed) = call(
        &app,
        &format!("/api/remediations/{task_id}/fix"),
        &next_owner,
        Some(json!({
            "workspaceId": workspace, "memberId": "next-owner",
            "documentId": document.to_string(), "documentVersion": 1
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{fixed}");
    let (status, _) = edit(&app, &detail, &operator, reown("fixed-stays", "owner")).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(finding_task().await["owner"]["id"], "next-owner");
    let (status, _) = edit(&app, &detail, &operator, reown("fixed-back", "next-owner")).await;
    assert_eq!(status, StatusCode::OK);

    // A closed task keeps its owner.
    let (status, verified) = call(
        &app,
        &format!("/api/remediations/{task_id}/verify"),
        &operator,
        Some(json!({"workspaceId": workspace, "memberId": "operator"})),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{verified}");
    assert_eq!(verified["status"], "verified");
    let (status, _) = edit(&app, &detail, &operator, reown("closed-stays", "owner")).await;
    assert_eq!(status, StatusCode::OK);
    let closed = finding_task().await;
    assert_eq!(closed["owner"]["id"], "next-owner", "{closed}");
    assert_eq!(assigned_entries(&closed), 6, "{closed}");
}
