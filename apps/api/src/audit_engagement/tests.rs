use std::{num::NonZeroU64, path::Path};

use axum::{
    Router,
    body::{Body, to_bytes},
    http::{Request, header},
};
use serde_json::{Value, json};
use sqlx::PgPool;
use tower::ServiceExt;

use super::*;
use crate::{
    access::{AccessPolicy, Role},
    github_transport::{Capture, Repository},
};

const ORIGIN: &str = "http://127.0.0.1:3000";
const ENGAGEMENTS: &str = "/api/audit-engagements";
const FINDINGS: &str = "/api/external-findings";

async fn send(
    app: &Router,
    path: &str,
    cookie: Option<&str>,
    body: Option<Value>,
) -> axum::response::Response {
    let mut request = match body {
        Some(_) => Request::post(path)
            .header(header::ORIGIN, ORIGIN)
            .header(header::CONTENT_TYPE, "application/json"),
        None => Request::get(path),
    };
    if let Some(cookie) = cookie {
        request = request.header(header::COOKIE, cookie);
    }
    let request = request
        .body(body.map_or_else(Body::empty, |value| Body::from(value.to_string())))
        .unwrap();
    app.clone().oneshot(request).await.unwrap()
}

/// A selection as the refusal list names its record.
/// A feedback event as the handoff carries it: without the author by name.
fn as_handed_off(mut event: Value) -> Value {
    event.as_object_mut().unwrap().remove("author");
    event
}

fn named(kind: &str, selection: &Value) -> Value {
    let mut record = selection.clone();
    record["kind"] = json!(kind);
    record
}

/// The request was refused, and exactly these records are the ones named.
fn assert_refused((status, body): (StatusCode, Value), expected: &[Value]) {
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["error"], "selection_unavailable");
    let refused: Vec<&Value> = body["refused"]
        .as_array()
        .unwrap()
        .iter()
        .map(|entry| &entry["record"])
        .collect();
    assert_eq!(refused, expected.iter().collect::<Vec<_>>(), "{body}");
}

/// The JSON response, or for a handoff package its verified handoff.json.
async fn call(app: &Router, path: &str, cookie: &str, body: Option<Value>) -> (StatusCode, Value) {
    let response = send(app, path, Some(cookie), body).await;
    assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
    let status = response.status();
    let package = response
        .headers()
        .get(header::CONTENT_TYPE)
        .is_some_and(|value| value == "application/zip");
    let bytes = to_bytes(response.into_body(), 8 * 1024 * 1024)
        .await
        .unwrap();
    if package {
        return (status, crate::handoff_package::test_support::unpack(&bytes));
    }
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
    let response = send(app, "/api/session", None, Some(json!({"code":code}))).await;
    assert_eq!(response.status(), StatusCode::NO_CONTENT);
    response.headers()[header::SET_COOKIE]
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_owned()
}

async fn capture(pool: &PgPool, workspace: &str, number: u64, merged_at: Option<&str>) -> String {
    let mut tx = pool.begin().await.unwrap();
    let captured = github_store::store_capture(
        &mut tx,
        None,
        workspace,
        &Repository {
            owner: "fixture",
            name: "audit",
        },
        NonZeroU64::new(number).unwrap(),
        Capture {
            repository_id: NonZeroU64::new(800),
            snapshot: serde_json::from_value(json!({
                "authorId":1, "mergedAt":merged_at,
                "headSha":"abcdabcdabcdabcdabcdabcdabcdabcdabcdabcd",
                "reviewsComplete":true, "dismissalHistoryComplete":true,
                "reviews":[], "dismissals":[]
            }))
            .unwrap(),
            review_failure: None,
            dismissal_failure: None,
        },
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();
    captured.check_id
}

/// The operator releases the engagement's selections to its audit team.
async fn release(app: &Router, operator: &str, engagement: &Value) -> Value {
    let path = format!(
        "{ENGAGEMENTS}/{}/release",
        engagement["id"].as_str().unwrap()
    );
    let body = json!({"workspaceId":engagement["workspaceId"], "memberId":engagement["createdByMemberId"]});
    let (status, released) = call(app, &path, operator, Some(body)).await;
    assert_eq!(status, StatusCode::OK, "{released}");
    released
}

async fn check_selection(app: &Router, operator: &str, id: &str) -> Value {
    let (status, response) = call(app, &format!("/api/checks/{id}/review"), operator, None).await;
    assert_eq!(status, StatusCode::OK, "{response}");
    json!({
        "kind":"check", "checkId":id, "evidenceRevisionDigest":response["evidenceRevisionDigest"]
    })
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn compact_handoff_can_fit_when_postgres_receipt_text_exceeds_the_download_limit() {
    const DOWNLOAD_LIMIT: usize = 8 * 1024 * 1024;
    const OBSERVATIONS: i64 = 46_000;

    let pool = crate::test_support::connect_and_migrate_env(
        "OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL",
    )
    .await;
    let workspace = access::random_token().unwrap();
    let app = crate::handoff_package::signed_app(
        AppState {
            pool: pool.clone(),
            evidence_store: None,
            access: AccessPolicy::new(ORIGIN, false, false).unwrap(),
            oidc: None,
            github: None,
        },
        Path::new("unused"),
    );
    let operator = sign_in(&app, &pool, &workspace, "operator", Role::Operator, None).await;
    sign_in(&app, &pool, &workspace, "auditor", Role::Reviewer, None).await;
    sqlx::query(
        "INSERT INTO checks (workspace_id, id, title, description, repository, checked_at, status, rule)
         VALUES ($1, 'large', 'Large sample', 'Synthetic', 'fixture/audit', '2026-01-10', 'passed', 'Fixture')",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO observations (workspace_id, id, check_id, label, detail, recorded_at, source)
         SELECT $1, 'observation-' || lpad(n::text, 6, '0'), 'large', 'Approval',
                repeat('x', 64), '2026-01-10', 'Synthetic'
         FROM generate_series(1, $2::bigint) n",
    )
    .bind(&workspace)
    .bind(OBSERVATIONS)
    .execute(&pool)
    .await
    .unwrap();

    let review = send(&app, "/api/checks/large/review", Some(&operator), None).await;
    assert_eq!(review.status(), StatusCode::OK);
    let digest = {
        let body = to_bytes(review.into_body(), 12 * 1024 * 1024)
            .await
            .unwrap();
        let review: Value = serde_json::from_slice(&body).unwrap();
        review["evidenceRevisionDigest"].clone()
    };
    let (status, engagement) = call(
        &app,
        ENGAGEMENTS,
        &operator,
        Some(json!({
            "workspaceId":workspace, "memberId":"operator", "requestId":"large-handoff",
            "title":"Large sample", "periodFrom":"2026-01-10", "accessStartsOn":"2026-01-01", "accessEndsOn":"2999-12-31", "periodUntil":"2026-01-20",
            "reviewerMemberId":"auditor",
            "selections":[{"kind":"check","checkId":"large","evidenceRevisionDigest":digest}]
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{engagement}");
    release(&app, &operator, &engagement).await;
    let receipt_text_bytes: i32 = sqlx::query_scalar(
        "SELECT octet_length(evidence::text) FROM review_evidence_receipts
         WHERE workspace_id = $1 AND check_id = 'large'",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(receipt_text_bytes as usize > DOWNLOAD_LIMIT);

    let path = format!(
        "{ENGAGEMENTS}/{}/export",
        engagement["id"].as_str().unwrap()
    );
    let exported = send(
        &app,
        &path,
        Some(&operator),
        Some(json!({"workspaceId":workspace,"memberId":"operator"})),
    )
    .await;
    assert_eq!(exported.status(), StatusCode::OK);
    let bytes = to_bytes(exported.into_body(), DOWNLOAD_LIMIT)
        .await
        .unwrap();
    let handoff = crate::handoff_package::test_support::unpack(&bytes);
    assert_eq!(
        handoff["checks"][0]["evidence"]["observations"]
            .as_array()
            .unwrap()
            .len(),
        OBSERVATIONS as usize,
        "receipt text {receipt_text_bytes} bytes, serialized handoff {} bytes",
        bytes.len()
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn engagements_pin_manual_evidence_and_export_only_selected_records() {
    let pool = crate::test_support::connect_and_migrate_env(
        "OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL",
    )
    .await;
    let workspace = access::random_token().unwrap();
    let other_workspace = access::random_token().unwrap();
    let app = crate::handoff_package::signed_app(
        AppState {
            pool: pool.clone(),
            evidence_store: None,
            access: AccessPolicy::new(ORIGIN, false, false).unwrap(),
            oidc: None,
            github: None,
        },
        Path::new("unused"),
    );
    let operator = sign_in(&app, &pool, &workspace, "operator", Role::Operator, None).await;
    let auditor = sign_in(&app, &pool, &workspace, "auditor", Role::Reviewer, None).await;
    let outsider = sign_in(&app, &pool, &workspace, "outsider", Role::Reviewer, None).await;
    let foreign = sign_in(
        &app,
        &pool,
        &other_workspace,
        "operator",
        Role::Operator,
        None,
    )
    .await;
    sqlx::query(
        "INSERT INTO workspace_member_profiles (workspace_id, member_id, display_name)
         VALUES ($1, 'operator', 'Priya Shah')",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();

    let definition = |workspace: &str| {
        json!({
            "workspaceId":workspace, "memberId":"operator", "requestId":"control",
            "title":"Release review", "scope":"Production", "objective":"Record release reviews.",
            "ownerMemberId":"operator", "applicability":"applicable", "nextReviewOn":"2027-01-01",
        })
    };
    let (status, created) = call(
        &app,
        "/api/controls",
        &operator,
        Some(definition(&workspace)),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let control = created["control"]["id"].as_str().unwrap();
    let (status, foreign_control) = call(
        &app,
        "/api/controls",
        &foreign,
        Some(definition(&other_workspace)),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{foreign_control}");
    let foreign_id = foreign_control["control"]["id"].as_str().unwrap();
    let manual_path = |id: &str| format!("/api/controls/{id}/manual-evidence");
    let manual_input = |workspace: &str, request: &str, evidence_on: &str| {
        json!({
            "workspaceId":workspace,"memberId":"operator","requestId":request,"expectedRevision":1,
            "title":"Custodian report","documentReference":format!("{request}.pdf"),
            "documentDigest":format!("sha256:{}", "a".repeat(64)),"evidenceOn":evidence_on,
        })
    };
    let (status, in_period) = call(
        &app,
        &manual_path(control),
        &operator,
        Some(manual_input(&workspace, "start", "2026-01-10")),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{in_period}");
    let (status, unselected) = call(
        &app,
        &manual_path(control),
        &operator,
        Some(manual_input(&workspace, "unselected", "2026-01-11")),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{unselected}");
    let (status, end) = call(
        &app,
        &manual_path(control),
        &operator,
        Some(manual_input(&workspace, "end", "2026-01-20")),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{end}");
    let (status, foreign_record) = call(
        &app,
        &manual_path(foreign_id),
        &foreign,
        Some(manual_input(&other_workspace, "foreign", "2026-01-10")),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{foreign_record}");

    let select = |control_id: &str, response: &Value| {
        json!({
            "controlId":control_id,"manualEvidenceId":response["evidence"]["id"]
        })
    };
    let selected = select(control, &in_period);
    let mut input = json!({
        "workspaceId":workspace, "memberId":"operator", "requestId":"manual-engagement",
        "title":"Manual evidence sample", "periodFrom":"2026-01-10", "accessStartsOn":"2026-01-01", "accessEndsOn":"2999-12-31", "periodUntil":"2026-01-20",
        "reviewerMemberId":"auditor", "selections":[],
        "manualEvidenceSelections":[select(foreign_id, &foreign_record)]
    });
    let hidden = (StatusCode::NOT_FOUND, json!({"error":"not_found"}));
    assert_refused(
        call(&app, ENGAGEMENTS, &operator, Some(input.clone())).await,
        &[named(
            "manual_evidence",
            &select(foreign_id, &foreign_record),
        )],
    );
    input["manualEvidenceSelections"] = json!([select(control, &end)]);
    assert_refused(
        call(&app, ENGAGEMENTS, &operator, Some(input.clone())).await,
        &[named("manual_evidence", &select(control, &end))],
    );
    input["manualEvidenceSelections"] = json!([selected]);
    let (status, engagement) = call(&app, ENGAGEMENTS, &operator, Some(input.clone())).await;
    assert_eq!(status, StatusCode::CREATED, "{engagement}");
    assert_eq!(
        call(&app, ENGAGEMENTS, &operator, Some(input)).await,
        (StatusCode::OK, engagement.clone())
    );
    release(&app, &operator, &engagement).await;
    let base = format!("{ENGAGEMENTS}/{}", engagement["id"].as_str().unwrap());
    let (status, detail) = call(&app, &base, &auditor, None).await;
    assert_eq!(status, StatusCode::OK, "{detail}");
    assert_eq!(detail["selections"], json!([]));
    assert_eq!(
        detail["manualEvidenceSelections"],
        json!([{
            "controlId":control, "manualEvidenceId":selected["manualEvidenceId"],
            "title":"Custodian report", "controlTitle":"Release review", "controlRevision":1
        }])
    );
    let wrong_role = (StatusCode::FORBIDDEN, json!({"error":"role_not_allowed"}));
    assert_eq!(
        call(&app, &manual_path(control), &auditor, None).await,
        wrong_role
    );

    let inspect = |control_id, item: &Value| {
        format!(
            "{base}/controls/{control_id}/manual-evidence/{}",
            item["evidence"]["id"].as_str().unwrap()
        )
    };
    let item_path = inspect(control, &in_period);
    let (status, pinned) = call(&app, &item_path, &auditor, None).await;
    assert_eq!(status, StatusCode::OK, "{pinned}");
    assert_eq!(pinned["access"]["memberId"], "auditor");
    let submitter = json!({"id":"operator","displayName":"Priya Shah"});
    assert_eq!(in_period["evidence"]["submittedBy"]["active"], true);
    assert_eq!(pinned["evidence"]["submittedBy"], submitter);
    assert_eq!(
        pinned["evidence"],
        crate::people::without_status(&in_period["evidence"])
    );
    assert_eq!(
        call(&app, &inspect(control, &unselected), &auditor, None).await,
        hidden
    );
    assert_eq!(
        call(&app, &inspect(foreign_id, &foreign_record), &auditor, None).await,
        hidden
    );
    assert_eq!(call(&app, &item_path, &outsider, None).await, hidden);
    assert_eq!(call(&app, &item_path, &foreign, None).await, hidden);

    let mut revised_control = definition(&workspace);
    revised_control["expectedRevision"] = json!(1);
    revised_control["requestId"] = json!("changed-control");
    revised_control["scope"] = json!("All releases");
    let (status, _) = call(
        &app,
        &format!("/api/controls/{control}/revisions"),
        &operator,
        Some(revised_control),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);

    let export = format!("{base}/export");
    let binding = json!({"workspaceId":workspace,"memberId":"auditor"});
    let (status, handoff) = call(&app, &export, &auditor, Some(binding.clone())).await;
    assert_eq!(status, StatusCode::OK, "{handoff}");
    assert_eq!(handoff["formatVersion"], 1);
    let mut as_exported = in_period["evidence"].clone();
    as_exported.as_object_mut().unwrap().remove("submittedBy");
    assert_eq!(
        handoff["manualEvidence"],
        json!([{"controlId":control,"evidence":as_exported}])
    );
    assert_eq!(handoff["checks"], json!([]));
    assert_eq!(handoff["reports"], json!([]));
    assert_eq!(handoff["feedback"], json!([]));
    assert_eq!(
        handoff["manualEvidence"][0]["evidence"]["controlRevision"],
        1
    );

    let feedback_path = format!("{base}/feedback");
    let target = json!({"kind":"manual_evidence","controlId":control,"manualEvidenceId":selected["manualEvidenceId"],
        "controlRevision":1,"documentDigest":in_period["evidence"]["documentDigest"]});
    let ask = json!({"workspaceId":workspace,"memberId":"auditor","requestId":"manual-feedback",
        "action":"follow_up","selection":target,"prompt":"Request a receipt."});
    for (field, value) in [
        ("manualEvidenceId", unselected["evidence"]["id"].clone()),
        ("controlId", json!(foreign_id)),
        ("controlRevision", json!(2)),
        (
            "documentDigest",
            json!(format!("sha256:{}", "b".repeat(64))),
        ),
    ] {
        let mut wrong = ask.clone();
        wrong["selection"][field] = value;
        assert_eq!(
            call(&app, &feedback_path, &auditor, Some(wrong)).await,
            hidden
        );
    }
    let mut malformed = ask.clone();
    malformed["selection"]
        .as_object_mut()
        .unwrap()
        .remove("controlRevision");
    assert_eq!(
        call(&app, &feedback_path, &auditor, Some(malformed))
            .await
            .0,
        StatusCode::BAD_REQUEST
    );
    for (cookie, ws, member, refused) in [
        (&operator, &workspace, "operator", &wrong_role),
        (&outsider, &workspace, "outsider", &hidden),
        (&foreign, &other_workspace, "operator", &wrong_role),
    ] {
        let mut wrong = ask.clone();
        wrong["workspaceId"] = json!(ws);
        wrong["memberId"] = json!(member);
        assert_eq!(
            call(&app, &feedback_path, cookie, Some(wrong)).await,
            *refused
        );
    }
    let mut invalid_disposition = ask.clone();
    invalid_disposition["action"] = json!("disposition");
    invalid_disposition["disposition"] = json!("accepted");
    invalid_disposition["rationale"] = json!("   ");
    assert_eq!(
        call(&app, &feedback_path, &auditor, Some(invalid_disposition))
            .await
            .0,
        StatusCode::BAD_REQUEST
    );
    let (status, opened) = call(&app, &feedback_path, &auditor, Some(ask.clone())).await;
    assert_eq!(status, StatusCode::CREATED, "{opened}");
    assert_eq!(opened["selection"], target);
    assert_eq!(
        call(&app, &feedback_path, &auditor, Some(ask.clone())).await,
        (StatusCode::OK, opened.clone())
    );
    let response = json!({"workspaceId":workspace,"memberId":"operator","requestId":"reply","action":"response",
        "followUpId":opened["id"],"note":"Receipt filed."});
    let mut wrong_actor = response.clone();
    wrong_actor["memberId"] = json!("auditor");
    assert_eq!(
        call(&app, &feedback_path, &auditor, Some(wrong_actor)).await,
        wrong_role
    );
    let (status, replied) = call(&app, &feedback_path, &operator, Some(response.clone())).await;
    assert_eq!(status, StatusCode::CREATED);
    let resolution = json!({"workspaceId":workspace,"memberId":"auditor","requestId":"resolve","action":"resolution",
        "followUpId":opened["id"],"note":"Confirmed."});
    let (status, resolved) = call(&app, &feedback_path, &auditor, Some(resolution)).await;
    assert_eq!(status, StatusCode::CREATED);
    assert_eq!(replied["selection"], target);
    assert_eq!(resolved["selection"], target);
    let thread_path = format!("{feedback_path}/{}", opened["id"].as_str().unwrap());
    let (status, thread) = call(&app, &thread_path, &auditor, None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(thread["resolved"], true);
    assert_eq!(
        thread["entries"],
        crate::people::without_status(&json!([resolved, replied]))
    );
    assert_eq!(call(&app, &thread_path, &outsider, None).await, hidden);
    let mut late = response;
    late["requestId"] = json!("late");
    assert_eq!(
        call(&app, &feedback_path, &operator, Some(late)).await,
        (StatusCode::CONFLICT, json!({"error":"follow_up_resolved"}))
    );
    let read_handoff = async || {
        let result = send(&app, &export, Some(&auditor), Some(binding.clone())).await;
        assert_eq!(result.status(), StatusCode::OK);
        let bytes = to_bytes(result.into_body(), 128 * 1024).await.unwrap();
        crate::handoff_package::test_support::unpack(&bytes)
    };
    let handoff = read_handoff().await;
    assert_eq!(
        handoff["feedback"],
        json!([opened.clone(), replied.clone(), resolved.clone()].map(as_handed_off))
    );
    assert_eq!(read_handoff().await, handoff);
    // Manual feedback shares the existing 1,000-event handoff cap and 50-row ledger page.
    sqlx::query("INSERT INTO audit_engagement_feedback
        (workspace_id, engagement_id, control_id, manual_evidence_id, manual_control_revision, manual_document_digest,
         kind, message, author_member_id, author_role, request_id, request_digest)
        SELECT workspace_id, engagement_id, control_id, manual_evidence_id, manual_control_revision, manual_document_digest,
               kind, message, author_member_id, author_role, 'manual-limit-' || n, request_digest
        FROM audit_engagement_feedback CROSS JOIN generate_series(1,998) n
        WHERE workspace_id=$1 AND engagement_id=$2 AND id=$3")
        .bind(&workspace).bind(engagement["id"].as_str().unwrap()).bind(opened["id"].as_str().unwrap().parse::<i64>().unwrap())
        .execute(&pool).await.unwrap();
    let (status, page) = call(&app, &feedback_path, &auditor, None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(page["entries"].as_array().unwrap().len(), 50);
    assert!(page["nextBefore"].is_string());
    assert_eq!(
        call(&app, &export, &auditor, Some(binding.clone())).await,
        (
            StatusCode::UNPROCESSABLE_ENTITY,
            json!({"error":"audit_handoff_too_large"})
        )
    );

    let (status, _) = call(
        &app,
        &format!("{base}/revoke"),
        &operator,
        Some(json!({"workspaceId":workspace,"memberId":"operator"})),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    // Revoking the auditor's only engagement ends their access and their session with it.
    let signed_out = (
        StatusCode::UNAUTHORIZED,
        json!({"error":"sign_in_required"}),
    );
    assert_eq!(
        call(&app, &feedback_path, &auditor, Some(ask)).await,
        signed_out
    );
    assert_eq!(call(&app, &thread_path, &auditor, None).await, signed_out);
    assert_eq!(call(&app, &item_path, &auditor, None).await, signed_out);
    assert_eq!(
        call(&app, &export, &auditor, Some(binding)).await,
        signed_out
    );
    let (_, retained) = call(&app, &item_path, &operator, None).await;
    assert_eq!(retained["evidence"], in_period["evidence"]);
}

mod assurance;
mod document_versions;
mod evidence_kinds;
mod follow_up_notifications;
mod handoff_package;
mod period;
mod policy_evidence;
mod populations;
mod requests;
mod risks;
mod team;

mod github_window_sample;
mod handoff_and_review;
