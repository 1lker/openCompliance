use std::path::Path;

use axum::{
    Router,
    body::{Body, to_bytes},
    http::{Method, Request, StatusCode, header},
};
use base64::Engine;
use serde_json::{Value, json};
use sqlx::PgPool;
use tower::ServiceExt;

use crate::{
    AppState,
    access::{self, AccessPolicy, Role},
};

const ORIGIN: &str = "http://127.0.0.1:3000";

async fn pool() -> PgPool {
    crate::test_support::connect_and_migrate_env("OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL")
        .await
}

fn build_app(pool: PgPool) -> Router {
    let state = AppState {
        pool,
        evidence_store: None,
        access: AccessPolicy::new(ORIGIN, false, false).unwrap(),
        oidc: None,
        github: None,
    };
    crate::app(state, Path::new("unused"))
}

async fn raw(
    app: &Router,
    method: Method,
    path: &str,
    cookie: &str,
    payload: Option<Value>,
) -> (StatusCode, Vec<u8>, Option<String>) {
    let mut builder = Request::builder()
        .method(method)
        .uri(path)
        .header(header::ORIGIN, ORIGIN)
        .header(header::COOKIE, cookie);
    let body = match payload {
        Some(value) => {
            builder = builder.header(header::CONTENT_TYPE, "application/json");
            Body::from(value.to_string())
        }
        None => Body::empty(),
    };
    let response = app
        .clone()
        .oneshot(builder.body(body).unwrap())
        .await
        .unwrap();
    let status = response.status();
    let content_type = response
        .headers()
        .get(header::CONTENT_TYPE)
        .map(|value| value.to_str().unwrap().to_owned());
    let bytes = to_bytes(response.into_body(), 4 * 1024 * 1024)
        .await
        .unwrap();
    (status, bytes.to_vec(), content_type)
}

async fn call(
    app: &Router,
    method: Method,
    path: &str,
    cookie: &str,
    payload: Option<Value>,
) -> (StatusCode, Value) {
    let (status, bytes, _) = raw(app, method, path, cookie, payload).await;
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

async fn sign_in(app: &Router, pool: &PgPool, workspace: &str, member: &str, role: Role) -> String {
    let code = crate::members::codes::issue_code(pool, workspace, member, role, None)
        .await
        .unwrap();
    let response = app
        .clone()
        .oneshot(
            Request::post("/api/session")
                .header(header::ORIGIN, ORIGIN)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(json!({ "code": code }).to_string()))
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

fn file(text: &str) -> String {
    base64::engine::general_purpose::STANDARD.encode(text)
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn another_workspaces_questionnaire_reads_exactly_like_no_questionnaire() {
    let pool = pool().await;
    let app = build_app(pool.clone());
    let ours = access::random_token().unwrap();
    let theirs = access::random_token().unwrap();
    let op = sign_in(&app, &pool, &ours, "op", Role::Operator).await;
    let other = sign_in(&app, &pool, &theirs, "op", Role::Operator).await;
    let mut upload = json!({"workspaceId": theirs, "memberId": "op", "requestId": "q"});
    upload["title"] = json!("Review");
    upload["requester"] = json!("Contoso");
    upload["file"] = json!(file("Is data backed up?\n"));
    let (status, created) = call(
        &app,
        Method::POST,
        "/api/security-questionnaires",
        &other,
        Some(upload),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let id = created["questionnaire"]["id"].as_str().unwrap();
    let missing = (i64::MAX).to_string();

    for path in [
        format!("/api/security-questionnaires/{id}"),
        format!("/api/security-questionnaires/{id}/export"),
    ] {
        let (status, body, _) = raw(&app, Method::GET, &path, &op, None).await;
        let (missing_status, missing_body, _) =
            raw(&app, Method::GET, &path.replace(id, &missing), &op, None).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        assert_eq!((status, body), (missing_status, missing_body));
    }
    let session = json!({"workspaceId": ours, "memberId": "op"});
    let path = format!("/api/security-questionnaires/{id}/suggestions");
    let (status, body, _) = raw(&app, Method::POST, &path, &op, Some(session.clone())).await;
    let (missing_status, missing_body, _) = raw(
        &app,
        Method::POST,
        &path.replace(id, &missing),
        &op,
        Some(session),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!((status, body), (missing_status, missing_body));
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn a_file_with_no_questions_or_not_a_spreadsheet_is_refused_with_its_reason() {
    let pool = pool().await;
    let app = build_app(pool.clone());
    let workspace = access::random_token().unwrap();
    let op = sign_in(&app, &pool, &workspace, "op", Role::Operator).await;
    for (request, content, code) in [
        (
            "a",
            base64::engine::general_purpose::STANDARD.encode([0xff_u8, 0xfe, 0x00]),
            "questionnaire_file_unreadable",
        ),
        (
            "b",
            file("Name,Owner\nLaptop,Ana\n"),
            "questionnaire_has_no_questions",
        ),
        (
            "c",
            "not base64!".to_owned(),
            "questionnaire_file_unreadable",
        ),
    ] {
        let body = json!({
            "workspaceId": workspace, "memberId": "op", "requestId": request,
            "title": "Review", "requester": "Contoso", "file": content,
        });
        let (status, refused) = call(
            &app,
            Method::POST,
            "/api/security-questionnaires",
            &op,
            Some(body),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{refused}");
        assert_eq!(refused["error"], code);
    }
}
