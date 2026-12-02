use std::{path::Path, process::Command, sync::Arc};

use axum::{
    Router,
    body::{Body, to_bytes},
    http::{Request, header},
    routing::{get, post},
};
use serde_json::{Value, json};
use tokio::net::TcpListener;
use tower::ServiceExt;
use url::Url;

use super::*;

const ORIGIN: &str = "http://127.0.0.1:3000";

async fn fixture_capture(router: &Router, cookie: &str, workspace: &str) -> (StatusCode, Value) {
    let response = router
        .clone()
        .oneshot(
            Request::post("/api/connectors/github/capture")
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::ORIGIN, ORIGIN)
                .header(header::COOKIE, cookie)
                .body(Body::from(
                    json!({"workspaceId": workspace, "pullRequest": 10}).to_string(),
                ))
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
async fn operator_captures_from_scoped_fixture_and_keeps_one_evidence_revision() {
    let pool = sqlx::PgPool::connect(
        &std::env::var("OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL").unwrap(),
    )
    .await
    .unwrap();
    sqlx::migrate!().run(&pool).await.unwrap();

    let server = Router::new()
        .route(
            "/app/installations/2/access_tokens",
            post(
                |headers: HeaderMap, Json(restrictions): Json<Value>| async move {
                    let assertion = headers[header::AUTHORIZATION].to_str().unwrap();
                    assert!(assertion.starts_with("Bearer ") && assertion.split('.').count() == 3);
                    assert_eq!(
                        restrictions,
                        json!({"repositories": ["app"], "permissions": {"pull_requests": "read"}})
                    );
                    (
                        StatusCode::CREATED,
                        Json(json!({"token": "synthetic-installation-token"})),
                    )
                },
            ),
        )
        .route(
            "/repos/example/app/pulls/10",
            get(|headers: HeaderMap| async move {
                assert_eq!(
                    headers[header::AUTHORIZATION],
                    "Bearer synthetic-installation-token"
                );
                Json(json!({
                    "number": 10,
                    "base": {"repo": {"full_name": "example/app"}},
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
            get(|| async { Json(json!([])) }),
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
    listener_task.abort();
}
