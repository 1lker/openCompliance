use std::{
    path::Path,
    sync::{Arc, Mutex},
};

use axum::{
    Extension, Router,
    body::{Body, to_bytes},
    http::{Request, StatusCode, header},
};
use serde_json::{Value, json};
use sqlx::PgPool;
use tower::ServiceExt;

use super::provider::{Completion, Error, Provider};
use crate::{
    AppState,
    access::{self, AccessPolicy, Role},
};

const ORIGIN: &str = "http://127.0.0.1:3000";
const DATABASE: &str = "OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL";
const CHECK: &str = "deploy-approval";

struct Fixture {
    pool: PgPool,
    workspace: String,
    foreign_workspace: String,
}

async fn fixture() -> Fixture {
    let pool = crate::test_support::connect_and_migrate_env(DATABASE).await;
    let workspace = access::random_token().unwrap();
    let foreign_workspace = access::random_token().unwrap();
    sqlx::query("INSERT INTO workspaces (id) VALUES ($1), ($2)")
        .bind(&workspace)
        .bind(&foreign_workspace)
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO checks (workspace_id, id, title, description, repository, checked_at, status, rule)
         VALUES ($1, 'deploy-approval', 'Production deploy approval', 'Deploys need an approval record',
                 'northwind/payments-api', '2026-12-01T09:00:00Z', 'insufficient_evidence', 'Approval before deploy'),
                ($1, 'passed-check', 'Branch protection', 'Main is protected',
                 'northwind/payments-api', '2026-12-01T09:00:00Z', 'passed', 'Protected main'),
                ($2, 'deploy-approval', 'Foreign deploy approval', 'Other workspace',
                 'contoso/ledger', '2026-12-01T09:00:00Z', 'insufficient_evidence', 'Approval before deploy')",
    )
    .bind(&workspace)
    .bind(&foreign_workspace)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO observations (workspace_id, id, check_id, label, detail, recorded_at, source)
         VALUES ($1, 'deploy-run', 'deploy-approval', 'Deploy run', 'Run 812 deployed without a linked approval',
                 '2026-12-01T08:59:00Z', 'GitHub Actions'),
                ($1, 'protected-branch', 'passed-check', 'Branch rule', 'Main requires review',
                 '2026-12-01T08:59:00Z', 'GitHub'),
                ($2, 'foreign-run', 'deploy-approval', 'Foreign run', 'Secret foreign detail',
                 '2026-12-01T08:59:00Z', 'GitHub Actions')",
    )
    .bind(&workspace)
    .bind(&foreign_workspace)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO workspace_member_profiles (workspace_id, member_id, display_name) VALUES ($1, 'operator', 'Priya Shah')",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();
    Fixture {
        pool,
        workspace,
        foreign_workspace,
    }
}

fn app(pool: &PgPool, provider: Option<Provider>) -> Router {
    let router = crate::app(
        AppState {
            pool: pool.clone(),
            evidence_store: None,
            access: AccessPolicy::new(ORIGIN, false, false).unwrap(),
            oidc: None,
            github: None,
        },
        Path::new("unused"),
    );
    match provider {
        Some(provider) => router.layer(Extension(provider)),
        None => router,
    }
}

/// A deterministic model that records every prompt it receives.
fn fake(reply: Result<&'static str, Error>) -> (Provider, Arc<Mutex<Vec<String>>>) {
    let prompts = Arc::new(Mutex::new(Vec::new()));
    let seen = prompts.clone();
    let reply = Arc::new(Mutex::new(Some(reply)));
    let provider = Provider::Fake(Arc::new(move |prompt: &str| {
        seen.lock().unwrap().push(prompt.to_owned());
        match reply.lock().unwrap().as_ref().unwrap() {
            Ok(content) => Ok(Completion {
                model: "local-test-model".into(),
                content: (*content).to_owned(),
            }),
            Err(Error::Timeout) => Err(Error::Timeout),
            Err(Error::Unavailable) => Err(Error::Unavailable),
            Err(Error::InvalidResponse) => Err(Error::InvalidResponse),
        }
    }));
    (provider, prompts)
}

const CITED: &str = r#"{"request": "Please share the approval record for deploy run 812.", "citations": ["deploy-run"]}"#;

async fn sign_in(
    app: &Router,
    pool: &PgPool,
    workspace: &str,
    member: &str,
    role: Role,
    check: Option<&str>,
) -> String {
    let code = crate::members::codes::issue_code(pool, workspace, member, role, check)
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

async fn call(
    app: &Router,
    method: &str,
    path: &str,
    cookie: &str,
    body: Option<Value>,
) -> (StatusCode, Value) {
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
    let bytes = to_bytes(response.into_body(), 256 * 1024).await.unwrap();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

async fn revision(app: &Router, cookie: &str, check: &str) -> String {
    let (status, review) = call(
        app,
        "GET",
        &format!("/api/checks/{check}/review"),
        cookie,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    review["evidenceRevisionDigest"]
        .as_str()
        .unwrap()
        .to_owned()
}

fn generate_body(workspace: &str, member: &str, revision: &str) -> Value {
    json!({
        "workspaceId": workspace, "memberId": member,
        "requestId": access::random_token().unwrap(), "evidenceRevisionDigest": revision,
    })
}

fn decide_body(workspace: &str, version: i64, decision: &str, text: Option<&str>) -> Value {
    json!({
        "workspaceId": workspace, "memberId": "operator", "requestId": access::random_token().unwrap(),
        "version": version, "decision": decision, "text": text,
    })
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn fabricated_inaccessible_or_missing_citations_cannot_be_approved() {
    let fixture = fixture().await;
    let path = format!("/api/checks/{CHECK}/drafts");
    for (reply, expected) in [
        (
            r#"{"request": "Share the approval.", "citations": ["deploy-run", "invented-ticket-9"]}"#,
            "unverified",
        ),
        (
            r#"{"request": "Share the approval.", "citations": ["foreign-run"]}"#,
            "unverified",
        ),
        (
            r#"{"request": "Share the approval.", "citations": ["protected-branch"]}"#,
            "unverified",
        ),
        (
            // Characters that nobody sees go, also when they are written as escapes.
            r#"{"request": "Share\u200b the\udb40\udc41 approval.", "citations": []}"#,
            "uncited",
        ),
    ] {
        let (provider, _) = fake(Ok(reply));
        let app = app(&fixture.pool, Some(provider));
        let operator = sign_in(
            &app,
            &fixture.pool,
            &fixture.workspace,
            "operator",
            Role::Operator,
            None,
        )
        .await;
        let digest = revision(&app, &operator, CHECK).await;
        let (status, created) = call(
            &app,
            "POST",
            &path,
            &operator,
            Some(generate_body(&fixture.workspace, "operator", &digest)),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED);
        assert_eq!(created["draft"]["citationState"], expected);
        assert_eq!(created["draft"]["text"], "Share the approval.");
        let decisions = format!(
            "{path}/{}/decisions",
            created["draft"]["id"].as_str().unwrap()
        );
        let (status, refused) = call(
            &app,
            "POST",
            &decisions,
            &operator,
            Some(decide_body(&fixture.workspace, 1, "approve", None)),
        )
        .await;
        assert_eq!(status, StatusCode::CONFLICT);
        assert_eq!(refused["error"], "draft_citations_unverified");
        let (status, dismissed) = call(
            &app,
            "POST",
            &decisions,
            &operator,
            Some(decide_body(&fixture.workspace, 1, "dismiss", None)),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(dismissed["draft"]["status"], "dismissed");
    }
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn only_operators_of_the_workspace_draft_follow_up_requests() {
    let fixture = fixture().await;
    let (provider, prompts) = fake(Ok(CITED));
    let app = app(&fixture.pool, Some(provider));
    let path = format!("/api/checks/{CHECK}/drafts");
    let operator = sign_in(
        &app,
        &fixture.pool,
        &fixture.workspace,
        "operator",
        Role::Operator,
        None,
    )
    .await;
    let digest = revision(&app, &operator, CHECK).await;
    let (status, created) = call(
        &app,
        "POST",
        &path,
        &operator,
        Some(generate_body(&fixture.workspace, "operator", &digest)),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let decisions = format!(
        "{path}/{}/decisions",
        created["draft"]["id"].as_str().unwrap()
    );

    let reviewer = sign_in(
        &app,
        &fixture.pool,
        &fixture.workspace,
        "reviewer",
        Role::Reviewer,
        Some(CHECK),
    )
    .await;
    let participant = sign_in(
        &app,
        &fixture.pool,
        &fixture.workspace,
        "participant",
        Role::Participant,
        None,
    )
    .await;
    let tester = sign_in(
        &app,
        &fixture.pool,
        &fixture.workspace,
        "tester",
        Role::Tester,
        None,
    )
    .await;
    for (cookie, member, expected) in [
        (&reviewer, "reviewer", StatusCode::FORBIDDEN),
        (&participant, "participant", StatusCode::FORBIDDEN),
        (&tester, "tester", StatusCode::FORBIDDEN),
    ] {
        let (status, _) = call(&app, "GET", &path, cookie, None).await;
        assert_eq!(status, expected, "{member} read");
        let (status, _) = call(
            &app,
            "POST",
            &path,
            cookie,
            Some(generate_body(&fixture.workspace, member, &digest)),
        )
        .await;
        assert_eq!(status, expected, "{member} generate");
        let mut body = decide_body(&fixture.workspace, 1, "dismiss", None);
        body["memberId"] = json!(member);
        let (status, _) = call(&app, "POST", &decisions, cookie, Some(body)).await;
        assert_eq!(status, expected, "{member} decide");
    }

    let foreign = sign_in(
        &app,
        &fixture.pool,
        &fixture.foreign_workspace,
        "operator",
        Role::Operator,
        None,
    )
    .await;
    let (status, foreign_state) = call(&app, "GET", &path, &foreign, None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(foreign_state["draft"], Value::Null);
    let mut cross = decide_body(&fixture.foreign_workspace, 1, "dismiss", None);
    cross["memberId"] = json!("operator");
    let (status, _) = call(&app, "POST", &decisions, &foreign, Some(cross)).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, _) = call(
        &app,
        "GET",
        "/api/checks/passed-check/drafts",
        &foreign,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, _) = call(
        &app,
        "POST",
        &path,
        &operator,
        Some(generate_body(
            &fixture.foreign_workspace,
            "operator",
            &digest,
        )),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(prompts.lock().unwrap().len(), 1);
    let (status, state) = call(&app, "GET", &path, &operator, None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(state["draft"]["status"], "pending");
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn the_database_refuses_a_second_pending_draft_for_a_check() {
    let fixture = fixture().await;
    let insert = |request: &'static str| {
        sqlx::query(
            "INSERT INTO check_drafts (workspace_id, check_id, requested_by_member_id, request_id, request_digest,
                 evidence_revision_digest, model, prompt_version, sources, citations)
             VALUES ($1, 'deploy-approval', 'operator', $2, $3, $4, 'local-test-model', 'v1', '[]', '[]')",
        )
        .bind(&fixture.workspace)
        .bind(request)
        .bind(vec![0_u8; 32])
        .bind(format!("sha256:{}", "c".repeat(64)))
        .execute(&fixture.pool)
    };
    insert("first").await.unwrap();
    let error = insert("second").await.unwrap_err();
    assert_eq!(
        error
            .as_database_error()
            .and_then(|error| error.constraint()),
        Some(super::ONE_PENDING_INDEX)
    );
    sqlx::query("UPDATE check_drafts SET pending = false WHERE workspace_id = $1")
        .bind(&fixture.workspace)
        .execute(&fixture.pool)
        .await
        .unwrap();
    insert("second").await.unwrap();
}
