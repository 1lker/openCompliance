use axum::{
    body::{Body, to_bytes},
    http::{Request, StatusCode, header},
};
use sqlx::postgres::PgPoolOptions;
use tower::ServiceExt;

use crate::{AppState, access::AccessPolicy, app};

#[tokio::test]
async fn routes_api_fallback_and_static_files_separately() {
    let pool = PgPoolOptions::new()
        .connect_lazy("postgres://dev@127.0.0.1/unused")
        .unwrap();
    let dist = tempfile::tempdir().unwrap();
    std::fs::write(dist.path().join("index.html"), "workspace").unwrap();
    let access = AccessPolicy::new("http://127.0.0.1:3000", false, false).unwrap();
    let app = app(
        AppState {
            pool,
            evidence_store: None,
            access,
            oidc: None,
            github: None,
        },
        dist.path(),
    );

    for (path, status, content_type, body) in [
        ("/", StatusCode::OK, Some("text/html"), "workspace"),
        ("/controls", StatusCode::OK, Some("text/html"), "workspace"),
        (
            "/audit-engagements",
            StatusCode::OK,
            Some("text/html"),
            "workspace",
        ),
        ("/assets/missing.js", StatusCode::NOT_FOUND, None, ""),
        (
            "/api",
            StatusCode::NOT_FOUND,
            Some("application/json"),
            r#"{"error":"not_found"}"#,
        ),
        (
            "/api/missing",
            StatusCode::NOT_FOUND,
            Some("application/json"),
            r#"{"error":"not_found"}"#,
        ),
    ] {
        let response = app
            .clone()
            .oneshot(Request::builder().uri(path).body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(response.status(), status, "{path}");
        assert_eq!(
            response
                .headers()
                .get(header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok()),
            content_type,
            "{path}"
        );
        if path.starts_with("/api") {
            assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
        }
        assert_eq!(
            to_bytes(response.into_body(), 1024).await.unwrap(),
            body,
            "{path}"
        );
    }
}
