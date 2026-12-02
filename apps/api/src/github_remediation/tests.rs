use std::{num::NonZeroU64, path::Path};

use axum::{
    Router,
    body::{Body, to_bytes},
    http::{Request, StatusCode, header},
};
use serde_json::{Value, json};
use sqlx::{PgPool, Postgres, Transaction};
use tower::ServiceExt;

use crate::{
    AppState,
    access::{self, AccessPolicy, Role},
    github_approval::{Outcome, RULE_VERSION},
    github_schedule_store::{self as schedules, Scope},
    github_store,
    github_transport::{Capture, Repository},
};

const ORIGIN: &str = "http://127.0.0.1:3000";
const HISTORY: &str = "/api/remediations/github";

async fn call(app: &Router, path: &str, cookie: &str, body: Option<Value>) -> (StatusCode, Value) {
    let request = if let Some(body) = body {
        Request::post(path)
            .header(header::ORIGIN, ORIGIN)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(body.to_string()))
    } else {
        Request::get(path).body(Body::empty())
    }
    .unwrap();
    let (mut parts, body) = request.into_parts();
    parts
        .headers
        .insert(header::COOKIE, cookie.parse().unwrap());
    let response = app
        .clone()
        .oneshot(Request::from_parts(parts, body))
        .await
        .unwrap();
    let status = response.status();
    let bytes = to_bytes(response.into_body(), 128 * 1024).await.unwrap();
    (status, serde_json::from_slice(&bytes).unwrap())
}

async fn fixture_check(
    tx: &mut Transaction<'_, Postgres>,
    workspace: &str,
    number: u64,
    decision: Option<&str>,
    merged_at: &str,
) -> String {
    let head = "abcdef0123abcdef0123abcdef0123abcdef0123";
    let reviews: Vec<_> = decision
        .into_iter()
        .map(|submitted_at| json!({
            "state": "approved", "id": 31, "reviewerId": 2, "commitSha": head, "submittedAt": submitted_at,
        }))
        .collect();
    let snapshot = serde_json::from_value(json!({
        "authorId": 1, "mergedAt": merged_at, "headSha": head,
        "reviewsComplete": true, "dismissalHistoryComplete": true,
        "reviews": reviews, "dismissals": [],
    }))
    .unwrap();
    let capture = github_store::store_capture(
        tx,
        None,
        workspace,
        &Repository {
            owner: "example",
            name: "remediation",
        },
        NonZeroU64::new(number).unwrap(),
        Capture {
            repository_id: NonZeroU64::new(51),
            snapshot,
            review_failure: None,
            dismissal_failure: None,
        },
    )
    .await
    .unwrap();
    assert_eq!(
        capture.outcome,
        if decision.is_some() {
            Outcome::Passed
        } else {
            Outcome::Failed
        }
    );
    capture.check_id
}

async fn fixture_run(
    tx: &mut Transaction<'_, Postgres>,
    workspace: &str,
    id: i64,
    lower: &str,
    upper: &str,
    outcome: &str,
    check: &str,
) {
    sqlx::query(
        "INSERT INTO github_scheduled_check_runs
             (workspace_id, id, installation_id, repository_id, due_at, window_from,
              recorded_at, rule_version, outcome, complete)
         VALUES ($1, $2, 2, 51, $4::text::timestamptz, $3::text::timestamptz,
                 $4::text::timestamptz + interval '1 minute', $5, $6::text::check_status, true)",
    )
    .bind(workspace)
    .bind(id)
    .bind(lower)
    .bind(upper)
    .bind(RULE_VERSION)
    .bind(outcome)
    .execute(&mut **tx)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO github_scheduled_check_run_checks (workspace_id, run_id, check_id)
         VALUES ($1, $2, $3)",
    )
    .bind(workspace)
    .bind(id)
    .bind(check)
    .execute(&mut **tx)
    .await
    .unwrap();
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for a disposable PostgreSQL DB"]
async fn remediation_keeps_original_failure_and_accepts_later_passing_evidence() {
    let pool = PgPool::connect(
        &std::env::var("OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL").unwrap(),
    )
    .await
    .unwrap();
    sqlx::migrate!().run(&pool).await.unwrap();
    let workspace = access::random_token().unwrap();
    let code = access::issue_code(&pool, &workspace, "operator", Role::Operator, None)
        .await
        .unwrap();
    let mut tx = pool.begin().await.unwrap();
    access::grant(&mut tx, &workspace, "owner", Role::Operator, None)
        .await
        .unwrap();
    schedules::configure(
        &mut tx,
        &workspace,
        Some(Scope {
            installation_id: NonZeroU64::new(2).unwrap(),
            repository_id: NonZeroU64::new(51).unwrap(),
        }),
        24,
        true,
    )
    .await
    .unwrap();
    let failure = fixture_check(&mut tx, &workspace, 71, None, "2026-01-01T12:00:00Z").await;
    let proof = fixture_check(
        &mut tx,
        &workspace,
        72,
        Some("2026-01-02T11:00:00Z"),
        "2026-01-02T12:00:00Z",
    )
    .await;
    let initial = "2026-01-01T00:00:00Z";
    let later = "2026-01-02T00:00:00Z";
    fixture_run(&mut tx, &workspace, 1, initial, later, "failed", &failure).await;
    fixture_run(
        &mut tx,
        &workspace,
        2,
        later,
        "2026-01-03T00:00:00Z",
        "passed",
        &proof,
    )
    .await;
    tx.commit().await.unwrap();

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
    let sign_in = app
        .clone()
        .oneshot(
            Request::post("/api/session")
                .header(header::ORIGIN, ORIGIN)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(json!({"code": code}).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(sign_in.status(), StatusCode::NO_CONTENT);
    let cookie = sign_in.headers()[header::SET_COOKIE]
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap();

    let (status, page) = call(&app, HISTORY, cookie, None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(page["owners"], json!(["operator", "owner"]));
    assert_eq!(page["tasks"], json!([]));
    let assign = json!({
        "workspaceId": workspace, "memberId": "operator", "failureRunId": "1",
        "failureCheckId": failure, "ownerMemberId": "owner",
    });
    let (status, task) = call(&app, HISTORY, cookie, Some(assign.clone())).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(task["ownerMemberId"], "owner");
    assert_eq!(task["failureCheckId"], failure);
    assert_eq!(task["observedAt"], "2026-01-02T00:01:00Z");
    assert!(task["proof"].is_null());
    assert_eq!(
        call(&app, HISTORY, cookie, Some(assign)).await,
        (StatusCode::OK, task.clone())
    );

    let verify_path = format!("{HISTORY}/{}/verify", task["id"].as_str().unwrap());
    let confirm = |run: &str, check: &str| {
        json!({
            "workspaceId": workspace, "memberId": "operator", "proofRunId": run, "proofCheckId": check,
        })
    };
    assert_eq!(
        call(&app, &verify_path, cookie, Some(confirm("1", &failure)))
            .await
            .0,
        StatusCode::CONFLICT
    );
    let (status, verified) = call(&app, &verify_path, cookie, Some(confirm("2", &proof))).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(verified["failureCheckId"], failure);
    assert_eq!(verified["observedAt"], task["observedAt"]);
    assert_eq!(verified["proof"]["checkId"], proof);
    assert_eq!(verified["proof"]["observedAt"], "2026-01-03T00:01:00Z");
    assert_eq!(
        call(&app, &verify_path, cookie, Some(confirm("2", &proof))).await,
        (StatusCode::OK, verified.clone())
    );

    access::revoke(&pool, &workspace, "owner").await.unwrap();
    let (_, page) = call(&app, HISTORY, cookie, None).await;
    assert_eq!(page["tasks"].as_array().unwrap().len(), 1);
    assert!(page["tasks"][0]["ownerMemberId"].is_null());
    assert_eq!(page["tasks"][0]["proof"], verified["proof"]);
    assert_eq!(page["tasks"][0]["failureCheckId"], failure);
}
