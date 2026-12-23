use std::path::Path;

use axum::{
    Router,
    body::{Body, to_bytes},
    http::{Method, Request, StatusCode, header},
};
use serde_json::{Value, json};
use sqlx::PgPool;
use tower::ServiceExt;

use crate::{
    AppState,
    access::{self, AccessPolicy, Role},
    capabilities::Preset,
    control_register::tests::{ORIGIN, sign_in},
};

const DATABASE: &str = "OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL";
const ASSESSMENTS: &str = "/api/hipaa-sra/assessments";

fn router(pool: &PgPool) -> Router {
    crate::app(
        AppState {
            pool: pool.clone(),
            evidence_store: None,
            access: AccessPolicy::new(ORIGIN, false, false).unwrap(),
            oidc: None,
            github: None,
        },
        Path::new("unused"),
    )
}

/// A compliance manager of a workspace of their own.
async fn manager(pool: &PgPool, app: &Router) -> String {
    let workspace = access::random_token().unwrap();
    let cookie = sign_in(pool, app, &workspace, "priya", Role::Operator).await;
    sqlx::query(
        "UPDATE workspace_members SET presets = $2 WHERE workspace_id = $1 AND member_id = 'priya'",
    )
    .bind(&workspace)
    .bind(vec![Preset::ComplianceManager])
    .execute(pool)
    .await
    .unwrap();
    cookie
}

async fn send(
    app: &Router,
    method: Method,
    path: &str,
    cookie: &str,
    body: Option<Value>,
) -> (StatusCode, Option<String>, Vec<u8>) {
    let mut request = Request::builder()
        .method(method)
        .uri(path)
        .header(header::COOKIE, cookie)
        .header(header::ORIGIN, ORIGIN);
    if body.is_some() {
        request = request.header(header::CONTENT_TYPE, "application/json");
    }
    let response = app
        .clone()
        .oneshot(
            request
                .body(body.map_or_else(Body::empty, |value| Body::from(value.to_string())))
                .unwrap(),
        )
        .await
        .unwrap();
    let status = response.status();
    let content_type = response
        .headers()
        .get(header::CONTENT_TYPE)
        .map(|value| value.to_str().unwrap().to_owned());
    let bytes = to_bytes(response.into_body(), usize::MAX).await.unwrap();
    (status, content_type, bytes.to_vec())
}

async fn call(
    app: &Router,
    method: Method,
    path: &str,
    cookie: &str,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let (status, _, bytes) = send(app, method, path, cookie, body).await;
    (status, serde_json::from_slice(&bytes).unwrap())
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn a_manager_assesses_through_the_router_and_another_workspace_sees_nothing() {
    let pool = crate::test_support::connect_and_migrate_env(DATABASE).await;
    let app = router(&pool);
    let priya = manager(&pool, &app).await;
    let olga = manager(&pool, &app).await;

    let (status, catalogue) =
        call(&app, Method::GET, "/api/hipaa-sra/catalogue", &priya, None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(catalogue["safeguards"].as_array().unwrap().len(), 65);
    assert_eq!(catalogue["threats"][0]["suggestedLikelihood"], 4);

    let create = json!({ "title": "2027 risk analysis", "requestId": "sra-2027" });
    let (status, created) = call(
        &app,
        Method::POST,
        ASSESSMENTS,
        &priya,
        Some(create.clone()),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let id = created["id"].as_str().unwrap().to_owned();
    assert_eq!(created["version"]["state"], "open");
    let (status, replayed) = call(&app, Method::POST, ASSESSMENTS, &priya, Some(create)).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(replayed["id"], created["id"]);

    // A safeguard reference keeps its parentheses through the path.
    let (status, answer) = call(
        &app,
        Method::PUT,
        &format!("{ASSESSMENTS}/{id}/safeguards/164.312(a)(2)(iv)"),
        &priya,
        Some(json!({ "status": "partial", "note": "Laptops only", "expectedUpdatedAt": null })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    assert_eq!(answer["safeguardId"], "164.312(a)(2)(iv)");
    assert_eq!(answer["answeredBy"]["id"], "priya");

    // An answer or a rating is replaced only by someone who read it, and a request must say what it read.
    let (status, rating) = call(
        &app,
        Method::PUT,
        &format!("{ASSESSMENTS}/{id}/threats/ransomware"),
        &priya,
        Some(json!({ "applicable": false, "expectedUpdatedAt": null })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{rating}");
    for (path, saved, change) in [
        (
            "safeguards/164.312(a)(2)(iv)",
            &answer["answeredAt"],
            json!({ "status": "partial", "note": "Laptops only" }),
        ),
        (
            "threats/ransomware",
            &rating["ratedAt"],
            json!({ "applicable": false }),
        ),
    ] {
        for (read, expected, code) in [
            (
                None,
                StatusCode::BAD_REQUEST,
                Some("expected_updated_at_required"),
            ),
            (
                Some(&Value::Null),
                StatusCode::CONFLICT,
                Some("revision_changed"),
            ),
            (Some(saved), StatusCode::OK, None),
        ] {
            let mut body = change.clone();
            if let Some(read) = read {
                body["expectedUpdatedAt"] = read.clone();
            }
            let path = format!("{ASSESSMENTS}/{id}/{path}");
            let (status, body) = call(&app, Method::PUT, &path, &priya, Some(body)).await;
            assert_eq!((status, body["error"].as_str()), (expected, code), "{body}");
        }
    }

    let (status, list) = call(&app, Method::GET, ASSESSMENTS, &priya, None).await;
    assert_eq!(status, StatusCode::OK);
    let current = &list["assessments"][0]["currentVersion"];
    assert_eq!(current["safeguardsAnswered"], 1);
    assert_eq!(current["threatsTotal"], 31);

    let (status, content_type, csv) = send(
        &app,
        Method::GET,
        &format!("{ASSESSMENTS}/{id}/versions/1/export"),
        &priya,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(content_type.as_deref(), Some("text/csv; charset=utf-8"));
    assert!(String::from_utf8(csv).unwrap().contains("Laptops only"));

    // Another workspace's assessment answers exactly like one that does not exist.
    let missing = call(
        &app,
        Method::GET,
        &format!("{ASSESSMENTS}/999999999999"),
        &olga,
        None,
    )
    .await;
    assert_eq!(missing.0, StatusCode::NOT_FOUND);
    let foreign = call(
        &app,
        Method::GET,
        &format!("{ASSESSMENTS}/{id}"),
        &olga,
        None,
    )
    .await;
    assert_eq!(foreign, missing);
    let (status, olga_list) = call(&app, Method::GET, ASSESSMENTS, &olga, None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(olga_list["assessments"], json!([]));
}
