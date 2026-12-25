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
    // The tester is told once, also when the request is sent twice.
    let told = "SELECT recipient_scope, link_path FROM notification_events
                WHERE workspace_id = $1 AND target_kind = 'external_finding' ORDER BY id";
    let notices: Vec<(Value, String)> = sqlx::query_as(told)
        .bind(&workspace)
        .fetch_all(&pool)
        .await
        .unwrap();
    let link = format!(
        "/audits/findings?finding={}",
        finding["id"].as_str().unwrap()
    );
    assert_eq!(
        notices,
        [(json!({"kind": "members", "ids": ["tester"]}), link)]
    );
    let mut conflicting = create.clone();
    conflicting["title"] = json!("Changed request");
    assert_eq!(
        call(&app, FINDINGS, &operator, Some(conflicting)).await.0,
        StatusCode::CONFLICT
    );
    let id = finding["id"].as_str().unwrap().to_owned();
    let detail = format!("{FINDINGS}/{id}");
    let reports = format!("{detail}/reports");
    // An edit made on an earlier title replaces no newer one; the title that is already there is no edit.
    for (request, title, expected) in [
        (
            "stale-edit",
            json!("Edited on an earlier title"),
            StatusCode::CONFLICT,
        ),
        ("same-edit", finding["title"].clone(), StatusCode::OK),
    ] {
        let edited = json!({
            "workspaceId": workspace, "memberId": "operator", "requestId": request, "title": title,
            "expected": {"title": "Earlier title", "scope": finding["scope"], "testerMemberId": "tester",
                "remediationOwnerMemberId": "owner"},
        });
        let (status, answer) = edit(&app, &detail, &operator, edited).await;
        assert_eq!(status, expected, "{answer}");
    }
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

    // Only the task's owner reads what the finding is about, on the task alone, while it is theirs.
    let fixer = sign_in(&app, &pool, &workspace, "fixer", Role::Operator, None).await;
    sqlx::query(
        "UPDATE workspace_members SET presets = ARRAY['contributor']::member_preset[]
         WHERE workspace_id = $1 AND member_id = 'fixer'",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();
    let due = (chrono::Utc::now().date_naive() + chrono::Duration::days(7)).to_string();
    let assign = json!({"workspaceId": workspace, "memberId": "operator", "requestId": "assign",
        "sourceKind": "external_finding", "sourceId": id, "ownerMemberId": "fixer",
        "severity": "high", "dueOn": due, "dueReason": "Agreed with the owner."});
    let (status, task) = call(&app, "/api/remediations", &operator, Some(assign.clone())).await;
    assert_eq!(status, StatusCode::OK, "{task}");
    let task = format!("/api/remediations/{}", task["id"].as_str().unwrap());
    let (_, own) = call(&app, &task, &fixer, None).await;
    assert_eq!(
        own["findingDetail"],
        json!({"scope": finding["scope"], "reportSummary": "Synthetic retained retest",
               "assessedOn": "2026-01-20"})
    );
    assert_eq!(
        call(&app, &detail, &fixer, None).await.0,
        StatusCode::FORBIDDEN
    );
    let (_, others) = call(&app, &task, &operator, None).await;
    assert!(others.get("findingDetail").is_none());
    let mut handed_over = assign;
    handed_over["requestId"] = json!("hand-over");
    handed_over["ownerMemberId"] = json!("owner");
    handed_over["expectedOwnerMemberId"] = json!("fixer");
    for field in ["severity", "dueOn", "dueReason"] {
        handed_over.as_object_mut().unwrap().remove(field);
    }
    let (status, body) = call(&app, "/api/remediations", &operator, Some(handed_over)).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        call(&app, &task, &fixer, None).await.0,
        StatusCode::NOT_FOUND
    );
    let (_, own) = call(&app, &task, &owner, None).await;
    assert_eq!(own["findingDetail"]["scope"], finding["scope"]);

    // Once the task closes, its owner still reads the task and no longer what the finding is about.
    sqlx::query(
        "WITH document AS (
             INSERT INTO evidence_documents
                 (workspace_id, title, classification, owner_member_id, created_by_member_id, request_id)
             VALUES ($1, 'Fix proof', 'internal', 'operator', 'operator', 'fix-proof') RETURNING id
         ), version AS (
             INSERT INTO evidence_document_versions
                 (workspace_id, document_id, version, content_digest, size_bytes, content_type,
                  file_name, uploaded_by_member_id, request_id)
             SELECT $1, id, 1, repeat('d', 64), 12, 'application/pdf', 'fix.pdf', 'owner', 'fix-proof'
             FROM document RETURNING document_id
         )
         UPDATE remediation_tasks
         SET fix_document_id = (SELECT document_id FROM version), fix_document_version = 1,
             fixed_by = 'owner', fixed_at = statement_timestamp(),
             verified_by = 'operator', verified_at = statement_timestamp()
         WHERE workspace_id = $1 AND source_kind = 'external_finding' AND source_id = $2",
    )
    .bind(&workspace)
    .bind(&id)
    .execute(&pool)
    .await
    .unwrap();
    let (status, closed) = call(&app, &task, &owner, None).await;
    assert_eq!(status, StatusCode::OK, "{closed}");
    assert_eq!(closed["status"], "verified");
    assert!(closed.get("findingDetail").is_none());
    let recorded_reads: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM access_events WHERE workspace_id = $1 AND member_id = 'fixer'
         AND kind = 'external_finding_read' AND external_finding_id = $2",
    )
    .bind(&workspace)
    .bind(&id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(recorded_reads, 1);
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
