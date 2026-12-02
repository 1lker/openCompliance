use std::{
    path::Path as FilePath,
    sync::{
        Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use axum::{
    Router,
    body::{Body, to_bytes},
    http::{Request, header},
    response::IntoResponse,
    routing::post,
};
use serde_json::{Value, json};
use sqlx::PgPool;
use tokio::{net::TcpListener, sync::Notify};
use tower::ServiceExt;

use super::*;
use crate::access::AccessPolicy;

const ORIGIN: &str = "http://127.0.0.1:3000";
const DRAFTS: &str = "/api/checks/change/drafts";
const REVIEW: &str = "/api/checks/change/review";

#[derive(Default)]
struct Fixture {
    requests: Mutex<Vec<Value>>,
    fail_next: AtomicBool,
    block_next: AtomicBool,
    started: Notify,
    resume: Notify,
}

async fn local_model(
    State(fixture): State<std::sync::Arc<Fixture>>,
    headers: HeaderMap,
    Json(input): Json<Value>,
) -> impl IntoResponse {
    assert!(!headers.contains_key(header::AUTHORIZATION));
    assert!(!headers.contains_key(header::COOKIE));
    fixture.requests.lock().unwrap().push(input);
    if fixture.block_next.swap(false, Ordering::SeqCst) {
        fixture.started.notify_one();
        fixture.resume.notified().await;
    }
    if fixture.fail_next.swap(false, Ordering::SeqCst) {
        return (StatusCode::SERVICE_UNAVAILABLE, "Synthetic provider error").into_response();
    }
    Json(json!({
        "model":"fixture:latest", "done":true, "done_reason":"stop",
        "response":"Which independent review record supports this approval?"
    }))
    .into_response()
}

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
    assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
    let status = response.status();
    let bytes = to_bytes(response.into_body(), 64 * 1024).await.unwrap();
    (status, serde_json::from_slice(&bytes).unwrap())
}

async fn sign_in(
    pool: &PgPool,
    app: &Router,
    workspace: &str,
    member: &str,
    role: Role,
    check: Option<&str>,
) -> String {
    let code = access::issue_code(pool, workspace, member, role, check)
        .await
        .unwrap();
    let response = app
        .clone()
        .oneshot(
            Request::post("/api/session")
                .header(header::ORIGIN, ORIGIN)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(json!({"code":code}).to_string()))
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

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn drafts_are_local_source_scoped_and_require_a_versioned_operator_decision() {
    let pool = PgPool::connect(
        &std::env::var("OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL").unwrap(),
    )
    .await
    .unwrap();
    sqlx::migrate!().run(&pool).await.unwrap();
    let workspace = access::random_token().unwrap();
    let app = crate::app(
        AppState {
            pool: pool.clone(),
            evidence_store: None,
            access: AccessPolicy::new(ORIGIN, false, false).unwrap(),
            oidc: None,
            github: None,
        },
        FilePath::new("unused"),
    );
    let operator = sign_in(&pool, &app, &workspace, "operator", Role::Operator, None).await;
    sqlx::query(
        "INSERT INTO checks (workspace_id,id,title,description,repository,checked_at,status,rule)
         VALUES ($1,'change','Synthetic check','Fixture','example/private','2026-01-04','passed','Fixture')"
    ).bind(&workspace).execute(&pool).await.unwrap();
    sqlx::query(
        "INSERT INTO observations (workspace_id,id,check_id,label,detail,recorded_at,source)
         VALUES
             ($1,'chosen','change','Approval record','A reviewer approved the final commit.','2026-01-03','Synthetic local fixture'),
             ($1,'other','change','Unrelated','UNSELECTED OBSERVATION','2026-01-03','Synthetic local fixture')",
    ).bind(&workspace).execute(&pool).await.unwrap();
    let reviewer = sign_in(
        &pool,
        &app,
        &workspace,
        "reviewer",
        Role::Reviewer,
        Some("change"),
    )
    .await;
    let outside = sign_in(&pool, &app, &workspace, "outside", Role::Reviewer, None).await;
    let foreign_workspace = access::random_token().unwrap();
    let foreign = sign_in(
        &pool,
        &app,
        &foreign_workspace,
        "operator",
        Role::Operator,
        None,
    )
    .await;
    let (status, initial) = call(&app, REVIEW, &operator, None).await;
    assert_eq!(status, StatusCode::OK, "{initial}");
    let digest = initial["evidenceRevisionDigest"].as_str().unwrap();
    let request = |member: &str, request: &str| {
        json!({
            "workspaceId":workspace, "memberId":member, "evidenceRevisionDigest":digest,
            "requestId":request, "observationId":"chosen",
        })
    };
    assert_eq!(
        call(&app, DRAFTS, &operator, None).await.1["generationEnabled"],
        false
    );
    assert_eq!(
        call(
            &app,
            DRAFTS,
            &operator,
            Some(request("operator", "disabled"))
        )
        .await,
        (
            StatusCode::SERVICE_UNAVAILABLE,
            json!({"error":"draft_generation_disabled"})
        )
    );

    let fixture = std::sync::Arc::new(Fixture::default());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let provider = Provider::fixture(listener.local_addr().unwrap());
    let provider_app = Router::new()
        .route("/api/generate", post(local_model))
        .with_state(fixture.clone());
    let server = tokio::spawn(async move { axum::serve(listener, provider_app).await.unwrap() });
    let app = app.layer(Extension(provider));

    assert_eq!(
        call(&app, DRAFTS, &operator, None).await.1["generationEnabled"],
        true
    );
    assert_eq!(
        call(&app, DRAFTS, &reviewer, None).await.1["generationEnabled"],
        false
    );
    for cookie in [&outside, &foreign] {
        assert_eq!(
            call(&app, DRAFTS, cookie, None).await,
            (StatusCode::NOT_FOUND, json!({"error":"not_found"}))
        );
    }
    assert_eq!(
        call(
            &app,
            DRAFTS,
            &reviewer,
            Some(request("reviewer", "reviewer-request"))
        )
        .await,
        (
            StatusCode::FORBIDDEN,
            json!({"error":"operator_role_required"})
        )
    );
    let wrong_origin = Request::post(DRAFTS)
        .header(header::ORIGIN, "http://127.0.0.1:3009")
        .header(header::COOKIE, &operator)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(request("operator", "wrong-origin").to_string()))
        .unwrap();
    assert_eq!(
        app.clone().oneshot(wrong_origin).await.unwrap().status(),
        StatusCode::FORBIDDEN
    );
    assert!(fixture.requests.lock().unwrap().is_empty());

    let generate = request("operator", "generate");
    fixture.block_next.store(true, Ordering::SeqCst);
    let pending = tokio::spawn({
        let (app, cookie, body) = (app.clone(), operator.clone(), generate.clone());
        async move { call(&app, DRAFTS, &cookie, Some(body)).await }
    });
    tokio::time::timeout(Duration::from_secs(5), fixture.started.notified())
        .await
        .unwrap();
    assert_eq!(
        call(&app, DRAFTS, &operator, Some(generate.clone())).await,
        (StatusCode::CONFLICT, json!({"error":"draft_in_progress"}))
    );
    fixture.resume.notify_one();
    let (status, generated) = pending.await.unwrap();
    assert_eq!(status, StatusCode::CREATED, "{generated}");
    let draft = &generated["draft"];
    assert_eq!(draft["status"], "pending");
    assert_eq!(draft["version"], 0);
    assert_eq!(draft["observation"]["id"], "chosen");
    assert_eq!(draft["evidenceRevisionDigest"], digest);
    assert_eq!(draft["promptTemplate"], "evidence-clarification-v1");
    assert_eq!(draft["model"], "fixture:latest");
    assert_eq!(draft["requestedBy"], "operator");
    assert_eq!(
        call(&app, DRAFTS, &operator, Some(generate)).await,
        (StatusCode::OK, generated.clone())
    );
    {
        let requests = fixture.requests.lock().unwrap();
        assert_eq!(requests.len(), 1);
        let sent = &requests[0];
        let prompt = sent["prompt"].as_str().unwrap();
        assert!(prompt.contains("A reviewer approved the final commit."));
        for private in [
            "UNSELECTED OBSERVATION",
            "example/private",
            workspace.as_str(),
            "operator",
        ] {
            assert!(!prompt.contains(private));
        }
        assert_eq!(
            draft["promptDigest"],
            format!("sha256:{:x}", Sha256::digest(prompt.as_bytes()))
        );
    }
    assert_eq!(
        call(&app, DRAFTS, &reviewer, None).await.1["drafts"],
        json!([])
    );

    let path = format!("{DRAFTS}/{}/decisions", draft["id"].as_str().unwrap());
    let decision = |request: &str, action: &str, version: i32| {
        json!({
            "workspaceId":workspace,"memberId":"operator","evidenceRevisionDigest":digest,
            "requestId":request,"action":action,"version":version,
        })
    };
    let mut edit = decision("edit", "edit", 0);
    edit["text"] = json!("  Please attach review CHG-042.  ");
    let (status, edited) = call(&app, &path, &operator, Some(edit)).await;
    assert_eq!(status, StatusCode::OK, "{edited}");
    assert_eq!(edited["draft"]["text"], "  Please attach review CHG-042.  ");
    assert_eq!(edited["draft"]["decisions"][0]["actorMemberId"], "operator");
    assert_eq!(
        call(
            &app,
            &path,
            &operator,
            Some(decision("wrong-version", "accept", 0))
        )
        .await,
        (
            StatusCode::CONFLICT,
            json!({"error":"draft_version_changed"})
        )
    );
    let accept = decision("accept", "accept", 1);
    let (status, accepted) = call(&app, &path, &operator, Some(accept.clone())).await;
    assert_eq!(status, StatusCode::OK, "{accepted}");
    assert_eq!(accepted["draft"]["status"], "accepted");
    assert_eq!(
        accepted["draft"]["decisions"][1]["text"],
        edited["draft"]["text"]
    );
    assert_eq!(
        call(&app, &path, &operator, Some(accept)).await,
        (StatusCode::OK, accepted)
    );
    let (_, visible) = call(&app, DRAFTS, &reviewer, None).await;
    assert_eq!(visible["drafts"][0]["text"], edited["draft"]["text"]);
    assert!(visible["drafts"][0].get("generatedText").is_none());
    assert!(visible["drafts"][0].get("decisions").is_none());

    let retry = request("operator", "retryable");
    fixture.fail_next.store(true, Ordering::SeqCst);
    assert_eq!(
        call(&app, DRAFTS, &operator, Some(retry.clone())).await,
        (
            StatusCode::BAD_GATEWAY,
            json!({"error":"draft_generation_unavailable"})
        )
    );
    let (status, second) = call(&app, DRAFTS, &operator, Some(retry)).await;
    assert_eq!(status, StatusCode::CREATED, "{second}");
    let second_path = format!(
        "{DRAFTS}/{}/decisions",
        second["draft"]["id"].as_str().unwrap()
    );
    let (status, rejected) = call(
        &app,
        &second_path,
        &operator,
        Some(decision("reject", "reject", 0)),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{rejected}");
    assert_eq!(rejected["draft"]["status"], "rejected");
    assert_eq!(
        call(&app, DRAFTS, &reviewer, None).await.1["drafts"],
        visible["drafts"]
    );
    let (_, check_review) = call(&app, REVIEW, &reviewer, None).await;
    assert_eq!(check_review["disposition"], "pending_review");
    assert_eq!(check_review["followUps"], json!([]));
    assert_eq!(check_review["evidence"], initial["evidence"]);

    fixture.block_next.store(true, Ordering::SeqCst);
    let stale = tokio::spawn({
        let (app, cookie, body) = (app.clone(), operator.clone(), request("operator", "stale"));
        async move { call(&app, DRAFTS, &cookie, Some(body)).await }
    });
    tokio::time::timeout(Duration::from_secs(5), fixture.started.notified())
        .await
        .unwrap();
    tokio::time::timeout(
        Duration::from_secs(3),
        sqlx::query(
            "UPDATE checks SET checked_at='2026-01-05' WHERE workspace_id=$1 AND id='change'",
        )
        .bind(&workspace)
        .execute(&pool),
    )
    .await
    .expect("no check lock may span inference")
    .unwrap();
    fixture.resume.notify_one();
    assert_eq!(
        stale.await.unwrap(),
        (StatusCode::CONFLICT, json!({"error":"revision_changed"}))
    );
    assert_eq!(
        call(&app, DRAFTS, &operator, None).await.1["drafts"]
            .as_array()
            .unwrap()
            .len(),
        2
    );

    let (_, current) = call(&app, REVIEW, &operator, None).await;
    let mut revoked_request = request("operator", "revoked");
    revoked_request["evidenceRevisionDigest"] = current["evidenceRevisionDigest"].clone();
    fixture.block_next.store(true, Ordering::SeqCst);
    let revoked = tokio::spawn({
        let (app, cookie) = (app.clone(), operator.clone());
        async move { call(&app, DRAFTS, &cookie, Some(revoked_request)).await }
    });
    tokio::time::timeout(Duration::from_secs(5), fixture.started.notified())
        .await
        .unwrap();
    tokio::time::timeout(
        Duration::from_secs(3),
        access::revoke(&pool, &workspace, "operator"),
    )
    .await
    .expect("no membership lock may span inference")
    .unwrap();
    fixture.resume.notify_one();
    assert_eq!(
        revoked.await.unwrap(),
        (
            StatusCode::UNAUTHORIZED,
            json!({"error":"sign_in_required"})
        )
    );
    assert_eq!(
        call(&app, DRAFTS, &reviewer, None).await.1["drafts"],
        visible["drafts"]
    );

    let events: Vec<String> = sqlx::query_scalar(
        "SELECT kind FROM access_events WHERE workspace_id=$1 AND check_id='change'
         AND kind IN ('check_draft_generated','check_draft_decided') ORDER BY id",
    )
    .bind(&workspace)
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(
        events,
        [
            "check_draft_generated",
            "check_draft_decided",
            "check_draft_decided",
            "check_draft_generated",
            "check_draft_decided",
        ]
    );
    server.abort();
}
