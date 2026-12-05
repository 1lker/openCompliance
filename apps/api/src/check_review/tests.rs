use std::path::Path;

use axum::{
    Router,
    body::{Body, to_bytes},
    http::{Request, Response, StatusCode, header},
};
use serde_json::{Value, json};
use sqlx::PgPool;
use tower::ServiceExt;

use crate::{
    AppState,
    access::{self, AccessPolicy, Role},
};

const ORIGIN: &str = "http://127.0.0.1:3000";
const REVIEW: &str = "/api/checks/change-approval/review";
const DISPOSITION: &str = "/api/checks/change-approval/review/disposition";
const FOLLOW_UPS: &str = "/api/checks/change-approval/review/follow-ups";

async fn send(
    app: &Router,
    path: &str,
    cookie: Option<&str>,
    origin: &str,
    payload: Option<Value>,
) -> Response<Body> {
    let mut request = match payload {
        Some(body) => Request::post(path)
            .header(header::ORIGIN, origin)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(body.to_string())),
        None => Request::get(path).body(Body::empty()),
    }
    .unwrap();
    if let Some(cookie) = cookie {
        request
            .headers_mut()
            .insert(header::COOKIE, cookie.parse().unwrap());
    }
    app.clone().oneshot(request).await.unwrap()
}

async fn result(response: Response<Body>) -> (StatusCode, Value) {
    assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
    let status = response.status();
    let bytes = to_bytes(response.into_body(), 128 * 1024).await.unwrap();
    (status, serde_json::from_slice(&bytes).unwrap())
}

async fn call(
    app: &Router,
    path: &str,
    cookie: &str,
    payload: Option<Value>,
) -> (StatusCode, Value) {
    result(send(app, path, Some(cookie), ORIGIN, payload).await).await
}

async fn sign_in(app: &Router, code: String) -> String {
    let response = send(
        app,
        "/api/session",
        None,
        ORIGIN,
        Some(json!({"code": code})),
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

fn action(
    workspace: &str,
    member: &str,
    revision: &str,
    request_id: &str,
    details: Value,
) -> Value {
    let mut body = json!({
        "workspaceId": workspace, "memberId": member,
        "evidenceRevisionDigest": revision, "requestId": request_id,
    });
    body.as_object_mut()
        .unwrap()
        .extend(details.as_object().unwrap().clone());
    body
}

fn replay_acknowledgement(request: &Value) -> (StatusCode, Value) {
    (
        StatusCode::OK,
        json!({
            "kind": "replay_acknowledged",
            "workspaceId": request["workspaceId"],
            "memberId": request["memberId"],
            "checkId": "change-approval",
            "evidenceRevisionDigest": request["evidenceRevisionDigest"],
            "requestId": request["requestId"],
        }),
    )
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn reviewer_grants_and_independent_actions_follow_the_exact_evidence_revision() {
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
    let foreign_workspace = access::random_token().unwrap();
    sqlx::query("INSERT INTO workspaces (id) VALUES ($1), ($2)")
        .bind(&workspace)
        .bind(&foreign_workspace)
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO checks (workspace_id, id, title, description, repository, checked_at, status, rule)
         SELECT input.workspace_id, input.id, 'Change approval', 'Synthetic review fixture',
                'example/audit-test', '2026-01-01T00:00:00Z', 'passed', 'Approval before merge'
         FROM (VALUES ($1, 'change-approval'), ($1, 'ungranted'), ($2, 'foreign-only'), ($1, 'github-approval-' || repeat('a', 64))) AS input(workspace_id, id)",
    )
    .bind(&workspace)
    .bind(&foreign_workspace)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO observations (workspace_id, id, check_id, label, detail, recorded_at, source)
         VALUES
            ($1, 'approval-observation', 'change-approval', 'Review', 'Reviewed final commit', '2026-01-01T00:00:00Z', 'Synthetic'),
            ($1, 'other-observation', 'ungranted', 'Review', 'Other merge', '2026-01-01T00:00:00Z', 'Synthetic')",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();

    let reviewer_code = crate::members::codes::issue_code(
        &pool,
        &workspace,
        "auditor",
        Role::Reviewer,
        Some("change-approval"),
    )
    .await
    .unwrap();
    let operator_code =
        crate::members::codes::issue_code(&pool, &workspace, "operator", Role::Operator, None)
            .await
            .unwrap();
    let app = crate::app(
        AppState {
            pool: pool.clone(),
            evidence_store: None,
            access: AccessPolicy::new(ORIGIN, false, false).unwrap(),
            oidc: None,
            github: None,
        },
        Path::new("unused"),
    );
    let auditor = sign_in(&app, reviewer_code).await;
    let operator = sign_in(&app, operator_code).await;

    assert_eq!(
        result(send(&app, REVIEW, None, ORIGIN, None).await).await,
        (
            StatusCode::UNAUTHORIZED,
            json!({"error":"sign_in_required"})
        )
    );
    let unavailable = (StatusCode::NOT_FOUND, json!({"error":"not_found"}));
    for path in [
        "/api/checks/ungranted/review",
        "/api/checks/foreign-only/review",
        "/api/checks/missing/review",
    ] {
        assert_eq!(
            call(&app, path, &auditor, None).await,
            unavailable,
            "{path}"
        );
    }
    let (status, initial) = call(&app, REVIEW, &auditor, None).await;
    assert_eq!(status, StatusCode::OK, "{initial}");
    assert_eq!(initial["workspaceId"], workspace);
    assert_eq!(initial["checkId"], "change-approval");
    assert_eq!(initial["memberId"], "auditor");
    assert_eq!(initial["role"], "reviewer");
    assert_eq!(initial["disposition"], "pending_review");
    assert!(initial["currentDisposition"].is_null());
    let missing_capture = format!("/api/checks/github-approval-{}/review", "a".repeat(64));
    assert_eq!(
        call(&app, &missing_capture, &operator, None).await,
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            json!({"error":"review_unavailable"})
        )
    );
    assert_eq!(
        initial["evidence"]["observations"][0]["detail"],
        "Reviewed final commit"
    );
    let revision = initial["evidenceRevisionDigest"].as_str().unwrap();
    let (status, evidence_before) =
        call(&app, "/api/checks/change-approval", &operator, None).await;
    assert_eq!(status, StatusCode::OK, "{evidence_before}");

    let accepted = json!({"disposition":"accepted", "rationale":"Reviewed final commit."});
    let accept = action(
        &workspace,
        "auditor",
        revision,
        "accept-1",
        accepted.clone(),
    );
    assert_eq!(
        call(
            &app,
            "/api/checks/ungranted/review/disposition",
            &auditor,
            Some(accept.clone())
        )
        .await,
        unavailable
    );
    assert_eq!(
        result(
            send(
                &app,
                DISPOSITION,
                Some(&auditor),
                "http://127.0.0.1:4000",
                Some(accept.clone())
            )
            .await
        )
        .await,
        (StatusCode::FORBIDDEN, json!({"error":"origin_not_allowed"}))
    );
    let misbound = action(
        &workspace,
        "operator",
        revision,
        "accept-1",
        accepted.clone(),
    );
    assert_eq!(
        call(&app, DISPOSITION, &auditor, Some(misbound.clone())).await,
        (StatusCode::FORBIDDEN, json!({"error":"session_changed"}))
    );
    assert_eq!(
        call(&app, DISPOSITION, &operator, Some(misbound)).await,
        (StatusCode::FORBIDDEN, json!({"error":"role_not_allowed"}))
    );
    let foreign_binding = action(
        &foreign_workspace,
        "auditor",
        revision,
        "accept-1",
        accepted,
    );
    assert_eq!(
        call(&app, DISPOSITION, &auditor, Some(foreign_binding)).await,
        unavailable
    );

    let (status, recorded) = call(&app, DISPOSITION, &auditor, Some(accept.clone())).await;
    assert_eq!(status, StatusCode::OK, "{recorded}");
    assert_eq!(recorded["disposition"], "accepted");
    assert_eq!(
        recorded["currentDisposition"]["reviewerMemberId"],
        "auditor"
    );
    assert_eq!(recorded["dispositionHistory"].as_array().unwrap().len(), 1);
    assert_eq!(
        call(&app, DISPOSITION, &auditor, Some(accept.clone())).await,
        replay_acknowledgement(&accept)
    );
    let mut changed_action = accept.clone();
    changed_action["rationale"] = json!("Changed on retry.");
    assert_eq!(
        call(&app, DISPOSITION, &auditor, Some(changed_action)).await,
        (
            StatusCode::CONFLICT,
            json!({"error":"idempotency_conflict"})
        )
    );

    let mut follow_up = action(
        &workspace,
        "auditor",
        revision,
        "follow-up-1",
        json!({
            "observationId":"other-observation", "prompt":"Provide the change ticket."
        }),
    );
    assert_eq!(
        call(&app, FOLLOW_UPS, &auditor, Some(follow_up.clone())).await,
        (
            StatusCode::BAD_REQUEST,
            json!({"error":"invalid_observation"})
        )
    );
    follow_up["observationId"] = json!("approval-observation");
    let (status, opened) = call(&app, FOLLOW_UPS, &auditor, Some(follow_up.clone())).await;
    assert_eq!(status, StatusCode::CREATED, "{opened}");
    assert_eq!(
        call(&app, FOLLOW_UPS, &auditor, Some(follow_up.clone())).await,
        replay_acknowledgement(&follow_up)
    );
    let id = opened["followUps"][0]["id"].as_str().unwrap();
    let response_path = format!("{FOLLOW_UPS}/{id}/responses");
    let resolve_path = format!("{FOLLOW_UPS}/{id}/resolve");
    assert_eq!(opened["followUps"][0]["status"], "open");
    assert_eq!(
        opened["followUps"][0]["observationId"],
        "approval-observation"
    );
    assert_eq!(opened["followUps"][0]["requestedByMemberId"], "auditor");

    let response_note = json!({"note":"Change ticket supplied.", "sourceReference":"CHG-411"});
    let wrong_responder = action(
        &workspace,
        "auditor",
        revision,
        "response-1",
        response_note.clone(),
    );
    assert_eq!(
        call(&app, &response_path, &auditor, Some(wrong_responder)).await,
        (StatusCode::FORBIDDEN, json!({"error":"role_not_allowed"}))
    );
    let response = action(
        &workspace,
        "operator",
        revision,
        "response-1",
        response_note,
    );
    let (status, responded) = call(&app, &response_path, &operator, Some(response.clone())).await;
    assert_eq!(status, StatusCode::OK, "{responded}");
    assert_eq!(responded["followUps"][0]["status"], "responded");
    let note = &responded["followUps"][0]["responses"][0];
    assert_eq!(note["authorMemberId"], "operator");
    assert_eq!(note["sourceReference"], "CHG-411");

    let resolution = action(
        &workspace,
        "auditor",
        revision,
        "resolve-1",
        json!({
            "resolutionNote":"Verified the change ticket."
        }),
    );
    let (status, resolved) = call(&app, &resolve_path, &auditor, Some(resolution.clone())).await;
    assert_eq!(status, StatusCode::OK, "{resolved}");
    let closed = &resolved["followUps"][0];
    assert_eq!(closed["status"], "resolved");
    assert_eq!(closed["resolvedByMemberId"], "auditor");
    assert_eq!(closed["resolutionNote"], "Verified the change ticket.");
    let mut as_seen_by_auditor = note.clone();
    as_seen_by_auditor["author"]
        .as_object_mut()
        .unwrap()
        .remove("active");
    assert_eq!(closed["responses"], json!([as_seen_by_auditor]));
    assert_eq!(
        call(&app, &resolve_path, &auditor, Some(resolution.clone())).await,
        replay_acknowledgement(&resolution)
    );
    assert_eq!(
        call(&app, &response_path, &operator, Some(response.clone())).await,
        replay_acknowledgement(&response)
    );
    let mut new_response = response;
    new_response["requestId"] = json!("response-2");
    assert_eq!(
        call(&app, &response_path, &operator, Some(new_response)).await,
        (StatusCode::CONFLICT, json!({"error":"follow_up_resolved"}))
    );
    assert_eq!(
        call(&app, "/api/checks/change-approval", &operator, None).await,
        (StatusCode::OK, evidence_before)
    );

    let unresolved = action(
        &workspace,
        "auditor",
        revision,
        "follow-up-unresolved",
        json!({"prompt":"Confirm the previous source before rollout."}),
    );
    assert_eq!(
        call(&app, FOLLOW_UPS, &auditor, Some(unresolved)).await.0,
        StatusCode::CREATED
    );

    sqlx::query(
        "UPDATE observations SET detail = 'Revised evidence for the final commit'
         WHERE workspace_id = $1 AND id = 'approval-observation'",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();
    let receipt_path = format!("{REVIEW}/revisions/{revision}");
    let (status, receipt) = call(&app, &receipt_path, &auditor, None).await;
    assert_eq!(status, StatusCode::OK, "{receipt}");
    assert_eq!(receipt["evidenceRevisionDigest"], revision);
    assert_eq!(receipt["evidence"], initial["evidence"]);

    let mut new_accept = accept.clone();
    new_accept["requestId"] = json!("new-stale-accept");
    let (status, conflict) = call(&app, DISPOSITION, &auditor, Some(new_accept)).await;
    assert_eq!(status, StatusCode::CONFLICT, "{conflict}");
    let current_revision = conflict["currentRevisionDigest"].as_str().unwrap();
    assert_ne!(current_revision, revision);
    assert_eq!(
        conflict,
        json!({"error":"revision_changed", "currentRevisionDigest": current_revision})
    );
    let (status, revised) = call(&app, REVIEW, &auditor, None).await;
    assert_eq!(status, StatusCode::OK, "{revised}");
    assert_eq!(revised["evidenceRevisionDigest"], current_revision);
    assert_eq!(revised["disposition"], "pending_review");
    assert_eq!(
        revised["currentDisposition"],
        recorded["currentDisposition"]
    );
    assert_eq!(
        revised["dispositionHistory"],
        recorded["dispositionHistory"]
    );
    assert_eq!(
        revised["evidence"]["observations"][0]["detail"],
        "Revised evidence for the final commit"
    );
    let revised_follow_ups = revised["followUps"].as_array().unwrap();
    assert!(revised_follow_ups.contains(closed));
    assert!(revised_follow_ups.iter().any(
        |entry| entry["status"] == "superseded" && entry["evidenceRevisionDigest"] == revision
    ));

    let exception = action(
        &workspace,
        "auditor",
        current_revision,
        "exception-revised",
        json!({"disposition":"exception_noted", "rationale":"The revised evidence documents an exception."}),
    );
    let (status, recorded_exception) = call(&app, DISPOSITION, &auditor, Some(exception)).await;
    assert_eq!(status, StatusCode::OK, "{recorded_exception}");
    assert_eq!(recorded_exception["disposition"], "exception_noted");
    let revised_follow_up = action(
        &workspace,
        "auditor",
        current_revision,
        "follow-up-revised",
        json!({"prompt":"Confirm the revised exception."}),
    );
    let (status, current) = call(&app, FOLLOW_UPS, &auditor, Some(revised_follow_up)).await;
    assert_eq!(status, StatusCode::CREATED, "{current}");
    assert_eq!(current["evidenceRevisionDigest"], current_revision);
    assert_eq!(current["disposition"], "exception_noted");
    let open = current["followUps"]
        .as_array()
        .unwrap()
        .iter()
        .find(|entry| entry["evidenceRevisionDigest"] == current_revision)
        .unwrap();
    assert_eq!(open["status"], "open");
    assert_eq!(open["prompt"], "Confirm the revised exception.");

    assert_eq!(
        call(&app, DISPOSITION, &auditor, Some(accept.clone())).await,
        replay_acknowledgement(&accept)
    );
    assert_eq!(
        call(&app, FOLLOW_UPS, &auditor, Some(follow_up.clone())).await,
        replay_acknowledgement(&follow_up)
    );
    assert_eq!(
        call(&app, REVIEW, &auditor, None).await,
        (StatusCode::OK, current.clone())
    );

    let changed = sqlx::query(
        "UPDATE review_evidence_receipts
         SET evidence = jsonb_set(evidence, '{observations,0,detail}', to_jsonb('Altered archived evidence'::text))
         WHERE workspace_id = $1 AND check_id = 'change-approval' AND evidence_revision_digest = $2",
    )
    .bind(&workspace)
    .bind(revision)
    .execute(&pool)
    .await
    .unwrap();
    assert_eq!(changed.rows_affected(), 1);
    let invalid_receipt = (
        StatusCode::INTERNAL_SERVER_ERROR,
        json!({"error":"review_unavailable"}),
    );
    assert_eq!(
        call(&app, &receipt_path, &auditor, None).await,
        invalid_receipt
    );
    assert_eq!(
        call(&app, DISPOSITION, &auditor, Some(accept)).await,
        invalid_receipt
    );
    assert_eq!(
        call(&app, REVIEW, &auditor, None).await,
        (StatusCode::OK, current)
    );

    let audit: Vec<(String, String)> = sqlx::query_as(
        "SELECT kind, member_id FROM access_events
         WHERE workspace_id = $1 AND check_id = 'change-approval'
           AND kind IN ('review_disposition_recorded', 'review_follow_up_opened',
                        'review_follow_up_responded', 'review_follow_up_resolved')
         ORDER BY id",
    )
    .bind(&workspace)
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(
        audit
            .iter()
            .map(|(kind, member)| (kind.as_str(), member.as_str()))
            .collect::<Vec<_>>(),
        [
            ("review_disposition_recorded", "auditor"),
            ("review_follow_up_opened", "auditor"),
            ("review_follow_up_responded", "operator"),
            ("review_follow_up_resolved", "auditor"),
            ("review_follow_up_opened", "auditor"),
            ("review_disposition_recorded", "auditor"),
            ("review_follow_up_opened", "auditor"),
        ]
    );
}

mod exceptions;
mod github_review_logins;
mod people;
