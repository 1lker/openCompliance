use std::path::Path;

use axum::{
    body::Body,
    http::{Request, StatusCode, header},
};
use serde_json::json;
use tower::ServiceExt;

use crate::{
    AppState,
    access::{self, AccessPolicy, Role},
    control_register::tests::{ORIGIN, call, sign_in},
};

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn cookie_banner_binds_the_publisher_and_bounds_public_records() {
    let pool = crate::test_support::connect_and_migrate_env(
        "OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL",
    )
    .await;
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
    let workspace = access::random_token().unwrap();
    let cookie = sign_in(&pool, &app, &workspace, "priya", Role::Operator).await;
    let path = "/api/cookie-banner";
    let origin = "https://shop.example";
    for (scope, member, expected) in [
        ("other", "priya", StatusCode::NOT_FOUND),
        (workspace.as_str(), "other", StatusCode::FORBIDDEN),
        (workspace.as_str(), "priya", StatusCode::OK),
    ] {
        let payload = json!({
            "workspaceId": scope, "memberId": member, "version": 0,
            "settings": {
                "origin": origin, "categories": ["analytics"],
                "texts": [{"language": "en", "title": "Cookies", "message": "Choose cookies"}]
            }
        });
        let request = Request::put(path)
            .header(header::COOKIE, &cookie)
            .header(header::ORIGIN, ORIGIN)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(payload.to_string()))
            .unwrap();
        assert_eq!(
            app.clone().oneshot(request).await.unwrap().status(),
            expected
        );
    }
    let events: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM access_events WHERE workspace_id = $1
         AND member_id = 'priya' AND kind = 'cookie_banner_published'",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(events, 1);
    let (status, dashboard) = call(&app, path, Some(&cookie), None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(dashboard["access"]["workspaceId"], workspace);
    let site = dashboard["notice"]["site_key"].as_str().unwrap();
    sqlx::query(
        "INSERT INTO cookie_decisions (site_key, version, visitor, language, accepted)
         SELECT $1, 1, repeat('a', 32), 'en', '{}' FROM generate_series(1, 10000)",
    )
    .bind(site)
    .execute(&pool)
    .await
    .unwrap();

    for report in [
        json!({"kind": "scan", "version": 1, "names": ["cart", "cart", "region"]}),
        json!({"kind": "choice", "version": 1, "visitor": "b".repeat(32),
               "language": "en", "accepted": []}),
    ] {
        let request = Request::post(format!("{path}/{site}"))
            .header(header::ORIGIN, origin)
            .header(header::CONTENT_TYPE, "text/plain")
            .body(Body::from(report.to_string()))
            .unwrap();
        let response = app.clone().oneshot(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::NO_CONTENT);
    }
    let retained: i64 =
        sqlx::query_scalar("SELECT count(*) FROM cookie_decisions WHERE site_key = $1")
            .bind(site)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(retained, 10_000);
    let (_, result) = call(&app, path, Some(&cookie), None).await;
    assert_eq!(result["decisions"][0]["visitor"], "b".repeat(32));
    assert_eq!(result["observations"].as_array().unwrap().len(), 2);
}
