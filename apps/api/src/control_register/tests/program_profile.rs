//! The company profile through the router: each step saves only its own answers, the revision
//! refuses a stale save, bad answers and another workspace are refused, and every save is one
//! activity event.

use std::path::Path;

use axum::{
    Router,
    body::{Body, to_bytes},
    http::{Request, StatusCode, header},
};
use serde_json::{Value, json};
use sqlx::PgPool;
use tower::ServiceExt;

use super::{ORIGIN, call, sign_in};
use crate::{
    AppState,
    access::{self, AccessPolicy, Role},
};

const DATABASE: &str = "OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL";
const PROFILE: &str = "/api/program/profile";

async fn setup() -> (PgPool, Router) {
    let pool = crate::test_support::connect_and_migrate_env(DATABASE).await;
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
    (pool, app)
}

async fn put(app: &Router, cookie: &str, body: Value) -> (StatusCode, Vec<u8>) {
    let response = app
        .clone()
        .oneshot(
            Request::put(PROFILE)
                .header(header::ORIGIN, ORIGIN)
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::COOKIE, cookie)
                .body(Body::from(body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    let status = response.status();
    (
        status,
        to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap()
            .to_vec(),
    )
}

fn json_of(bytes: &[u8]) -> Value {
    serde_json::from_slice(bytes).unwrap()
}

fn save(workspace: &str, revision: i64, step: &str, answers: Value) -> Value {
    json!({
        "workspaceId": workspace, "memberId": "operator", "expectedRevision": revision,
        "step": step, "answers": answers
    })
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn each_step_saves_its_own_answers_and_a_stale_or_foreign_save_is_refused() {
    let (pool, app) = setup().await;
    let workspace = access::random_token().unwrap();
    let operator = sign_in(&pool, &app, &workspace, "operator", Role::Operator).await;

    // Nothing is recorded yet.
    let (status, read) = call(&app, PROFILE, Some(&operator), None).await;
    assert_eq!(status, StatusCode::OK, "{read}");
    assert_eq!(read["profile"], Value::Null);

    // The company step saves its four answers only; systems answers sent with it are ignored.
    let (status, body) = put(
        &app,
        &operator,
        save(
            &workspace,
            0,
            "company",
            json!({"headcount": "up_to_50", "workModel": "remote", "markets": ["eu", "us"],
                   "dataKinds": ["personal"], "cloudProviders": ["aws"]}),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
    let profile = &json_of(&body)["profile"];
    assert_eq!(profile["revision"], 1);
    assert_eq!(profile["completedSteps"], json!(["company"]));
    assert_eq!(profile["answers"]["headcount"], "up_to_50");
    assert_eq!(profile["answers"]["markets"], json!(["eu", "us"]));
    assert_eq!(profile["answers"]["cloudProviders"], json!([]));
    assert_eq!(profile["updatedBy"]["id"], "operator");

    // The systems step saves its five and keeps the company answers; steps stay in setup order.
    let (status, body) = put(
        &app,
        &operator,
        save(
            &workspace,
            1,
            "systems",
            json!({"cloudProviders": ["aws", "google_cloud"], "codeHosts": ["github"],
                   "markets": []}),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
    let profile = &json_of(&body)["profile"];
    assert_eq!(profile["revision"], 2);
    assert_eq!(profile["answers"]["markets"], json!(["eu", "us"]));
    assert_eq!(
        profile["answers"]["cloudProviders"],
        json!(["aws", "google_cloud"])
    );
    assert_eq!(profile["answers"]["codeHosts"], json!(["github"]));

    let (status, body) = put(
        &app,
        &operator,
        save(&workspace, 2, "frameworks", json!({})),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
    let profile = &json_of(&body)["profile"];
    assert_eq!(
        profile["completedSteps"],
        json!(["company", "frameworks", "systems"])
    );
    assert_eq!(profile["answers"]["codeHosts"], json!(["github"]));

    // Saving a step again replaces its answers and lists the step once.
    let (status, body) = put(
        &app,
        &operator,
        save(&workspace, 3, "company", json!({"markets": ["tr"]})),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
    let profile = &json_of(&body)["profile"];
    assert_eq!(profile["revision"], 4);
    assert_eq!(profile["answers"]["markets"], json!(["tr"]));
    assert_eq!(profile["answers"]["headcount"], Value::Null);
    assert_eq!(
        profile["completedSteps"],
        json!(["company", "frameworks", "systems"])
    );

    // A save read at an older revision is refused and changes nothing.
    let (status, body) = put(
        &app,
        &operator,
        save(&workspace, 3, "company", json!({"markets": ["uk"]})),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(json_of(&body)["error"], "revision_changed");

    // Unknown, repeated and negative inputs are refused.
    for bad in [
        save(&workspace, 4, "company", json!({"markets": ["mars"]})),
        save(&workspace, 4, "company", json!({"markets": ["eu", "eu"]})),
        save(&workspace, -1, "company", json!({})),
        save(&workspace, 4, "billing", json!({})),
    ] {
        let (status, _) = put(&app, &operator, bad).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
    }

    // Another workspace in the body reads exactly like one that does not exist.
    let foreign = access::random_token().unwrap();
    let (foreign_status, foreign_body) =
        put(&app, &operator, save(&foreign, 4, "company", json!({}))).await;
    let (missing_status, missing_body) = put(
        &app,
        &operator,
        save("no-such-workspace", 4, "company", json!({})),
    )
    .await;
    assert_eq!(foreign_status, StatusCode::NOT_FOUND);
    assert_eq!(missing_status, StatusCode::NOT_FOUND);
    assert_eq!(foreign_body, missing_body);

    // Another member's ID in the body is refused.
    let mut impostor = save(&workspace, 4, "company", json!({}));
    impostor["memberId"] = json!("someone-else");
    let (status, body) = put(&app, &operator, impostor).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(json_of(&body)["error"], "session_binding_mismatch");

    // One event per accepted save.
    let events: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM access_events WHERE workspace_id = $1 AND kind = 'program_profile_updated'",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(events, 4);
}
