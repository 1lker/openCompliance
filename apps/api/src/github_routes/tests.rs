use std::{
    path::Path,
    process::Command,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
};

use axum::{
    Router,
    body::{Body, to_bytes},
    http::{Request, header},
    response::IntoResponse,
    routing::{get, post},
};
use serde_json::{Value, json};
use tokio::net::TcpListener;
use tower::ServiceExt;
use url::Url;

use super::*;

const ORIGIN: &str = "http://127.0.0.1:3000";

async fn fixture_capture(router: &Router, cookie: &str, workspace: &str) -> (StatusCode, Value) {
    post_fixture(
        router,
        cookie,
        "/api/connectors/github/capture",
        json!({"workspaceId": workspace, "pullRequest": 10}),
    )
    .await
}

async fn post_fixture(
    router: &Router,
    cookie: &str,
    path: &str,
    body: Value,
) -> (StatusCode, Value) {
    let response = router
        .clone()
        .oneshot(
            Request::post(path)
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::ORIGIN, ORIGIN)
                .header(header::COOKIE, cookie)
                .body(Body::from(body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    (
        response.status(),
        serde_json::from_slice(&to_bytes(response.into_body(), 4096).await.unwrap()).unwrap(),
    )
}

#[tokio::test]
#[ignore = "requires openssl and OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for a disposable PostgreSQL DB"]
async fn operator_captures_scoped_evidence_and_advances_only_complete_contiguous_windows() {
    let pool = sqlx::PgPool::connect(
        &std::env::var("OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL").unwrap(),
    )
    .await
    .unwrap();
    sqlx::migrate!().run(&pool).await.unwrap();

    let block_events = Arc::new(AtomicBool::new(false));
    let fixture_events = Arc::clone(&block_events);
    let list_reads = Arc::new(AtomicUsize::new(0));
    let fixture_lists = Arc::clone(&list_reads);
    let server = Router::new()
        .route(
            "/app/installations/2/access_tokens",
            post(
                |headers: HeaderMap, Json(restrictions): Json<Value>| async move {
                    let assertion = headers[header::AUTHORIZATION].to_str().unwrap();
                    assert!(assertion.starts_with("Bearer ") && assertion.split('.').count() == 3);
                    assert_eq!(restrictions["repositories"], json!(["app"]));
                    let permissions = &restrictions["permissions"];
                    assert!(
                        permissions == &json!({"pull_requests": "read"})
                            || permissions == &json!({"pull_requests": "read", "metadata": "read"})
                    );
                    (
                        StatusCode::CREATED,
                        Json(json!({"token": "synthetic-installation-token"})),
                    )
                },
            ),
        )
        .route(
            "/installation/repositories",
            get(|headers: HeaderMap| async move {
                assert_eq!(headers[header::AUTHORIZATION], "Bearer synthetic-installation-token");
                Json(json!({"total_count": 1, "repositories": [{"id": 987, "full_name": "example/app"}]}))
            }),
        )
        .route(
            "/repos/example/app/pulls",
            get(move || async move {
                fixture_lists.fetch_add(1, Ordering::Relaxed);
                Json(json!([{
                    "id": 746,
                    "number": 10,
                    "state": "closed",
                    "base": {"repo": {"id": 987, "full_name": "example/app"}},
                    "updated_at": "2026-01-01T00:04:00Z",
                    "merged_at": "2026-01-01T00:03:00Z"
                }]))
            }),
        )
        .route(
            "/repos/example/app/pulls/10",
            get(|headers: HeaderMap| async move {
                assert_eq!(
                    headers[header::AUTHORIZATION],
                    "Bearer synthetic-installation-token"
                );
                Json(json!({
                    "id": 746,
                    "number": 10,
                    "base": {"repo": {"id": 987, "full_name": "example/app"}},
                    "head": {"sha": "abcdef0123abcdef0123abcdef0123abcdef0123"},
                    "user": {"id": 1},
                    "merged": true,
                    "merged_at": "2026-01-01T00:03:00Z"
                }))
            }),
        )
        .route(
            "/repos/example/app/pulls/10/reviews",
            get(|| async {
                Json(json!([{
                    "id": 5,
                    "commit_id": "abcdef0123abcdef0123abcdef0123abcdef0123",
                    "user": {"id": 2},
                    "submitted_at": "2026-01-01T00:01:00Z",
                    "state": "APPROVED"
                }]))
            }),
        )
        .route(
            "/repos/example/app/issues/10/events",
            get(move || async move {
                if fixture_events.load(Ordering::Relaxed) {
                    StatusCode::FORBIDDEN.into_response()
                } else {
                    Json(json!([])).into_response()
                }
            }),
        );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let api = Url::parse(&format!("http://{}/", listener.local_addr().unwrap())).unwrap();
    let listener_task = tokio::spawn(axum::serve(listener, server).into_future());

    let key = Command::new("openssl")
        .args([
            "genpkey",
            "-algorithm",
            "RSA",
            "-pkeyopt",
            "rsa_keygen_bits:2048",
        ])
        .output()
        .unwrap();
    assert!(key.status.success());
    let workspace = access::random_token().unwrap();
    let code = access::issue_code(&pool, &workspace, "operator", Role::Operator, None)
        .await
        .unwrap();
    let router = crate::app(
        AppState {
            pool: pool.clone(),
            access: AccessPolicy::new(ORIGIN, false, false).unwrap(),
            oidc: None,
            github: Some(Arc::new(Connection {
                workspace: workspace.clone(),
                owner: "example".into(),
                name: "app".into(),
                credentials: AppCredentials::new(
                    NonZeroU64::new(1).unwrap(),
                    NonZeroU64::new(2).unwrap(),
                    &key.stdout,
                )
                .unwrap(),
                transport: GitHubTransport::with_api(api).unwrap(),
            })),
        },
        Path::new("unused"),
    );
    let sign_in = router
        .clone()
        .oneshot(
            Request::post("/api/session")
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::ORIGIN, ORIGIN)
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

    assert_eq!(
        fixture_capture(&router, "", &workspace).await.0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        fixture_capture(&router, cookie, "different-workspace")
            .await
            .0,
        StatusCode::FORBIDDEN
    );
    let first = fixture_capture(&router, cookie, &workspace).await;
    assert_eq!(first.0, StatusCode::OK);
    assert_eq!(first.1["outcome"], "passed");
    assert_eq!(first, fixture_capture(&router, cookie, &workspace).await);
    let check = first.1["checkId"].as_str().unwrap();
    let audited: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM access_events
         WHERE workspace_id = $1 AND member_id = 'operator'
           AND kind = 'github_evidence_captured' AND check_id = $2",
    )
    .bind(&workspace)
    .bind(check)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(audited, 2);
    let saved: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM github_change_captures WHERE workspace_id = $1 AND check_id = $2",
    )
    .bind(&workspace)
    .bind(check)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(saved, 1);

    let window_path = "/api/connectors/github/window";
    let from = "2026-01-01T00:00:00Z";
    let until = "2026-01-02T00:00:00Z";
    let payload = |workspace: &str, from: &str, until: &str| {
        json!({
            "workspaceId": workspace, "from": from, "until": until
        })
    };
    assert_eq!(
        post_fixture(&router, "", window_path, payload(&workspace, from, until))
            .await
            .0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        post_fixture(&router, cookie, window_path, payload("other", from, until))
            .await
            .0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        post_fixture(
            &router,
            cookie,
            window_path,
            payload(&workspace, from, from)
        )
        .await
        .0,
        StatusCode::BAD_REQUEST
    );

    block_events.store(true, Ordering::Relaxed);
    let partial = post_fixture(
        &router,
        cookie,
        window_path,
        payload(&workspace, from, until),
    )
    .await;
    assert_eq!(partial.0, StatusCode::OK);
    assert_eq!(partial.1["status"], "incomplete");
    assert!(partial.1["checkpoint"].is_null());
    assert_eq!(partial.1["reason"], "source_scope_unavailable");

    block_events.store(false, Ordering::Relaxed);
    let window = post_fixture(
        &router,
        cookie,
        window_path,
        payload(&workspace, from, until),
    )
    .await;
    assert_eq!(window.0, StatusCode::OK);
    assert_eq!(
        window.1,
        json!({"status":"complete", "checkpoint": until, "captured": 1})
    );
    let verified_lists = list_reads.load(Ordering::Relaxed);
    block_events.store(true, Ordering::Relaxed);
    assert_eq!(
        window,
        post_fixture(
            &router,
            cookie,
            window_path,
            payload(&workspace, from, until)
        )
        .await
    );

    let later = "2026-01-03T00:00:00Z";
    let gap = post_fixture(
        &router,
        cookie,
        window_path,
        payload(&workspace, later, "2026-01-04T00:00:00Z"),
    )
    .await;
    assert_eq!(gap.0, StatusCode::CONFLICT);
    assert_eq!(gap.1["checkpoint"], until);
    assert_eq!(list_reads.load(Ordering::Relaxed), verified_lists);
    block_events.store(false, Ordering::Relaxed);
    let empty = post_fixture(
        &router,
        cookie,
        window_path,
        payload(&workspace, until, later),
    )
    .await;
    assert_eq!(empty.0, StatusCode::OK);
    assert_eq!(
        empty.1,
        json!({"status":"complete", "checkpoint": later, "captured": 0})
    );
    let (one, two) = tokio::join!(
        post_fixture(
            &router,
            cookie,
            window_path,
            payload(&workspace, later, "2026-01-04T00:00:00Z")
        ),
        post_fixture(
            &router,
            cookie,
            window_path,
            payload(&workspace, later, "2026-01-05T00:00:00Z")
        ),
    );
    let (winner, competing) = if one.0 == StatusCode::OK {
        (one, two)
    } else {
        (two, one)
    };
    assert_eq!(winner.0, StatusCode::OK);
    assert_eq!(competing.0, StatusCode::CONFLICT);
    assert_eq!(winner.1["checkpoint"], competing.1["checkpoint"]);
    let window_events: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM access_events WHERE workspace_id = $1 AND member_id = 'operator'
           AND kind = 'github_window_collected'",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(window_events, 5);
    listener_task.abort();
}
