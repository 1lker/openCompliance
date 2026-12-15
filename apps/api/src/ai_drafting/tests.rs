use crate::{AppState, access};
use axum::{
    body::{Body, to_bytes},
    http::{Request, StatusCode, header},
};
use serde_json::Value;
use serde_json::json;
use std::path::Path;
use tower::ServiceExt;

const DATABASE: &str = "OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL";
const ORIGIN: &str = "http://127.0.0.1:3000";

#[tokio::test]
#[ignore = "OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL"]
async fn disabled_calls_are_logged_and_sources_are_workspace_scoped() {
    let pool = crate::test_support::connect_and_migrate_env(DATABASE).await;
    let app = crate::app(
        AppState {
            pool: pool.clone(),
            evidence_store: None,
            access: access::AccessPolicy::new(ORIGIN, false, false).unwrap(),
            oidc: None,
            github: None,
        },
        Path::new("unused"),
    );
    let workspace = access::random_token().unwrap();
    let other = access::random_token().unwrap();
    let mut cookie = String::new();
    for id in [&other, &workspace] {
        let code =
            crate::members::codes::issue_code(&pool, id, "alex", access::Role::Operator, None)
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
        cookie = response.headers()[header::SET_COOKIE]
            .to_str()
            .unwrap()
            .split(';')
            .next()
            .unwrap()
            .to_owned();
    }
    for (path, body) in [
        ("test", json!({})),
        ("policy", json!({"templateId":"example"})),
        ("answer", json!({"question":"Synthetic question"})),
    ] {
        let response = app
            .clone()
            .oneshot(
                Request::post(format!("/api/ai-drafting/{path}"))
                    .header(header::ORIGIN, ORIGIN)
                    .header(header::COOKIE, &cookie)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(body.to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::CONFLICT);
        let value: Value =
            serde_json::from_slice(&to_bytes(response.into_body(), 4096).await.unwrap()).unwrap();
        assert_eq!(
            value,
            json!({"error":"drafting_not_configured","sources":[]})
        );
    }
    let count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM access_events WHERE workspace_id=$1
         AND kind IN ('ai_drafting_test_requested','ai_policy_draft_requested','ai_answer_requested')",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(count, 3);
    sqlx::query(
        "INSERT INTO ai_drafting_library_answers(workspace_id,id,title,answer,approved)
        VALUES ($1,'1','Pending','Private',false),($2,'2','Other','Private',true)",
    )
    .bind(&workspace)
    .bind(&other)
    .execute(&pool)
    .await
    .unwrap();
    let save = app
        .clone()
        .oneshot(
            Request::put("/api/ai-drafting/settings")
                .header(header::ORIGIN, ORIGIN)
                .header(header::COOKIE, &cookie)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({"enabled":true,"baseUrl":"https://example.test","model":"sample",
            "version":0,"workspaceId":workspace,"memberId":"alex"})
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(save.status(), StatusCode::OK);
    let mut missing = None;
    for question in ["Private", "Absent"] {
        let response = app
            .clone()
            .oneshot(
                Request::post("/api/ai-drafting/answer")
                    .header(header::ORIGIN, ORIGIN)
                    .header(header::COOKIE, &cookie)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(json!({"question":question}).to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
        let body = to_bytes(response.into_body(), 4096).await.unwrap();
        assert_eq!(missing.get_or_insert(body.clone()), &body);
    }
}
