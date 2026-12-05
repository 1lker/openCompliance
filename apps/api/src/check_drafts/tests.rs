use std::{
    path::Path,
    sync::{Arc, Mutex},
};

use axum::{
    Extension, Router,
    body::{Body, to_bytes},
    http::{Request, StatusCode, header},
};
use chrono::Utc;
use serde_json::{Value, json};
use sqlx::PgPool;
use tower::ServiceExt;

use super::{
    citation_state,
    provider::{Completion, Error, Provider},
    types::{CitationState, DraftSource},
};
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
    let pool = PgPool::connect(&std::env::var(DATABASE).unwrap())
        .await
        .unwrap();
    open_compliance_migrations::MIGRATOR
        .run(&pool)
        .await
        .unwrap();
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

async fn check_status(pool: &PgPool, workspace: &str, check: &str) -> String {
    sqlx::query_scalar("SELECT status::text FROM checks WHERE workspace_id = $1 AND id = $2")
        .bind(workspace)
        .bind(check)
        .fetch_one(pool)
        .await
        .unwrap()
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn cited_draft_is_edited_and_approved_without_changing_the_check_result() {
    let fixture = fixture().await;
    let (provider, prompts) = fake(Ok(CITED));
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
    let path = format!("/api/checks/{CHECK}/drafts");

    let (status, empty) = call(&app, "GET", &path, &operator, None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(empty["drafting"], "available");
    assert_eq!(empty["draft"], Value::Null);

    let digest = revision(&app, &operator, CHECK).await;
    let body = generate_body(&fixture.workspace, "operator", &digest);
    let (status, created) = call(&app, "POST", &path, &operator, Some(body.clone())).await;
    assert_eq!(status, StatusCode::CREATED);
    let draft = &created["draft"];
    assert_eq!(draft["status"], "pending");
    assert_eq!(draft["citationState"], "cited");
    assert_eq!(draft["model"], "local-test-model");
    assert_eq!(draft["promptVersion"], super::PROMPT_VERSION);
    assert_eq!(draft["evidenceRevisionDigest"], digest.as_str());
    assert_eq!(draft["sources"][0]["id"], "deploy-run");
    assert_eq!(draft["sources"][0]["cited"], true);
    assert_eq!(draft["history"][0]["actor"]["displayName"], "Priya Shah");

    let prompt = prompts.lock().unwrap().join("\n");
    assert!(prompt.contains("Run 812 deployed without a linked approval"));
    assert!(!prompt.contains("Secret foreign detail"));
    assert!(!prompt.contains("Main requires review"));

    let (status, replayed) = call(&app, "POST", &path, &operator, Some(body)).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(replayed["draft"]["id"], draft["id"]);
    assert_eq!(prompts.lock().unwrap().len(), 1);

    let decisions = format!("{path}/{}/decisions", draft["id"].as_str().unwrap());
    let (status, _) = call(
        &app,
        "POST",
        &decisions,
        &operator,
        Some(decide_body(&fixture.workspace, 1, "edit", None)),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let edited_text = "Please attach the approval for deploy run 812 on 1 Dec.";
    let (status, edited) = call(
        &app,
        "POST",
        &decisions,
        &operator,
        Some(decide_body(
            &fixture.workspace,
            1,
            "edit",
            Some(edited_text),
        )),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(edited["draft"]["version"], 2);
    assert_eq!(edited["draft"]["text"], edited_text);
    let (status, _) = call(
        &app,
        "POST",
        &decisions,
        &operator,
        Some(decide_body(&fixture.workspace, 1, "approve", None)),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    let (status, approved) = call(
        &app,
        "POST",
        &decisions,
        &operator,
        Some(decide_body(&fixture.workspace, 2, "approve", None)),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(approved["draft"]["status"], "approved");
    assert_eq!(approved["draft"]["text"], edited_text);
    let versions: Vec<(&str, &str)> = approved["draft"]["history"]
        .as_array()
        .unwrap()
        .iter()
        .map(|event| {
            (
                event["action"].as_str().unwrap(),
                event["text"].as_str().unwrap(),
            )
        })
        .collect();
    assert_eq!(
        versions,
        [
            ("approved", edited_text),
            ("edited", edited_text),
            (
                "generated",
                "Please share the approval record for deploy run 812."
            )
        ]
    );
    let (status, _) = call(
        &app,
        "POST",
        &decisions,
        &operator,
        Some(decide_body(&fixture.workspace, 3, "dismiss", None)),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);

    assert_eq!(
        check_status(&fixture.pool, &fixture.workspace, CHECK).await,
        "insufficient_evidence"
    );
    let reviews: i64 = sqlx::query_scalar("SELECT (SELECT count(*) FROM review_dispositions WHERE workspace_id = $1) + (SELECT count(*) FROM review_follow_ups WHERE workspace_id = $1)")
        .bind(&fixture.workspace)
        .fetch_one(&fixture.pool)
        .await
        .unwrap();
    assert_eq!(reviews, 0);
    let kinds: Vec<String> = sqlx::query_scalar(
        "SELECT kind FROM access_events WHERE workspace_id = $1 AND kind LIKE 'check_draft_%' ORDER BY occurred_at, kind",
    )
    .bind(&fixture.workspace)
    .fetch_all(&fixture.pool)
    .await
    .unwrap();
    assert_eq!(
        kinds,
        [
            "check_draft_generated",
            "check_draft_edited",
            "check_draft_approved"
        ]
    );

    let passed = revision(&app, &operator, "passed-check").await;
    let (status, _) = call(
        &app,
        "POST",
        "/api/checks/passed-check/drafts",
        &operator,
        Some(generate_body(&fixture.workspace, "operator", &passed)),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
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
            r#"{"request": "Share the approval.", "citations": []}"#,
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
async fn disabled_or_failing_provider_leaves_the_check_result_available() {
    let fixture = fixture().await;
    let path = format!("/api/checks/{CHECK}/drafts");

    let disabled = app(&fixture.pool, None);
    let operator = sign_in(
        &disabled,
        &fixture.pool,
        &fixture.workspace,
        "operator",
        Role::Operator,
        None,
    )
    .await;
    let (status, state) = call(&disabled, "GET", &path, &operator, None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(state["drafting"], "not_configured");
    let digest = revision(&disabled, &operator, CHECK).await;
    let (status, _) = call(
        &disabled,
        "POST",
        &path,
        &operator,
        Some(generate_body(&fixture.workspace, "operator", &digest)),
    )
    .await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    let (status, check) = call(
        &disabled,
        "GET",
        &format!("/api/checks/{CHECK}"),
        &operator,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(check["check"]["status"], "insufficient_evidence");

    for (reply, expected) in [
        (Err(Error::Unavailable), StatusCode::BAD_GATEWAY),
        (Err(Error::Timeout), StatusCode::GATEWAY_TIMEOUT),
        (Ok("I cannot help with that."), StatusCode::BAD_GATEWAY),
    ] {
        let (provider, _) = fake(reply);
        let failing = app(&fixture.pool, Some(provider));
        let (status, _) = call(
            &failing,
            "POST",
            &path,
            &operator,
            Some(generate_body(&fixture.workspace, "operator", &digest)),
        )
        .await;
        assert_eq!(status, expected);
        let (status, state) = call(&failing, "GET", &path, &operator, None).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(state["draft"], Value::Null);
        let (status, _) = call(
            &failing,
            "GET",
            &format!("/api/checks/{CHECK}/review"),
            &operator,
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
    }
    assert_eq!(
        check_status(&fixture.pool, &fixture.workspace, CHECK).await,
        "insufficient_evidence"
    );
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

#[test]
fn citations_outside_the_source_set_are_unverified() {
    let sources = [DraftSource {
        id: "deploy-run".into(),
        label: "Deploy run".into(),
        detail: "Run 812".into(),
        source: "GitHub Actions".into(),
        recorded_at: Utc::now(),
    }];
    assert_eq!(
        citation_state(&sources, &["deploy-run".into()]).0,
        CitationState::Cited
    );
    assert_eq!(citation_state(&sources, &[]).0, CitationState::Uncited);
    assert_eq!(
        citation_state(&sources, &["deploy-run".into(), "invented".into()]),
        (CitationState::Unverified, 1)
    );
}

async fn pending_drafts(pool: &PgPool, workspace: &str) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM check_drafts WHERE workspace_id = $1 AND pending")
        .bind(workspace)
        .fetch_one(pool)
        .await
        .unwrap()
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn a_check_has_one_pending_draft_at_a_time() {
    let fixture = fixture().await;
    let (provider, _) = fake(Ok(CITED));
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
    let path = format!("/api/checks/{CHECK}/drafts");
    let digest = revision(&app, &operator, CHECK).await;

    let (first, second) = tokio::join!(
        call(
            &app,
            "POST",
            &path,
            &operator,
            Some(generate_body(&fixture.workspace, "operator", &digest)),
        ),
        call(
            &app,
            "POST",
            &path,
            &operator,
            Some(generate_body(&fixture.workspace, "operator", &digest)),
        ),
    );
    let mut statuses = [first.0, second.0];
    statuses.sort();
    assert_eq!(statuses, [StatusCode::CREATED, StatusCode::CONFLICT]);
    let refused = if first.0 == StatusCode::CONFLICT {
        &first.1
    } else {
        &second.1
    };
    assert_eq!(refused["error"], "draft_pending");
    assert_eq!(pending_drafts(&fixture.pool, &fixture.workspace).await, 1);

    let (status, state) = call(&app, "GET", &path, &operator, None).await;
    assert_eq!(status, StatusCode::OK);
    let pending_id = state["draft"]["id"].as_str().unwrap().to_owned();
    let (status, _) = call(
        &app,
        "POST",
        &path,
        &operator,
        Some(generate_body(&fixture.workspace, "operator", &digest)),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);

    let (status, _) = call(
        &app,
        "POST",
        &format!("{path}/{pending_id}/decisions"),
        &operator,
        Some(decide_body(&fixture.workspace, 1, "dismiss", None)),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, next) = call(
        &app,
        "POST",
        &path,
        &operator,
        Some(generate_body(&fixture.workspace, "operator", &digest)),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    assert_eq!(next["draft"]["status"], "pending");
    assert_ne!(next["draft"]["id"], pending_id.as_str());
    assert_eq!(next["earlier"][0]["id"], pending_id.as_str());
    assert_eq!(next["earlier"][0]["status"], "dismissed");
    assert_eq!(pending_drafts(&fixture.pool, &fixture.workspace).await, 1);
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

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn retried_requests_replay_and_reused_request_ids_conflict() {
    let fixture = fixture().await;
    let (provider, _) = fake(Ok(CITED));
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
    let path = format!("/api/checks/{CHECK}/drafts");
    let digest = revision(&app, &operator, CHECK).await;
    let generation = generate_body(&fixture.workspace, "operator", &digest);
    let (status, created) = call(&app, "POST", &path, &operator, Some(generation.clone())).await;
    assert_eq!(status, StatusCode::CREATED);
    let decisions = format!(
        "{path}/{}/decisions",
        created["draft"]["id"].as_str().unwrap()
    );

    let mut reused = decide_body(&fixture.workspace, 1, "dismiss", None);
    reused["requestId"] = generation["requestId"].clone();
    let (status, refused) = call(&app, "POST", &decisions, &operator, Some(reused)).await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(refused["error"], "request_id_reused");

    let dismissal = decide_body(&fixture.workspace, 1, "dismiss", None);
    let (status, dismissed) =
        call(&app, "POST", &decisions, &operator, Some(dismissal.clone())).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(dismissed["drafting"], "available");

    let unconfigured = self::app(&fixture.pool, None);
    let (status, replayed) = call(
        &unconfigured,
        "POST",
        &decisions,
        &operator,
        Some(dismissal.clone()),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(replayed["drafting"], "not_configured");
    assert_eq!(replayed["draft"]["id"], dismissed["draft"]["id"]);
    assert_eq!(replayed["draft"]["status"], "dismissed");

    let mut reused = generate_body(&fixture.workspace, "operator", &digest);
    reused["requestId"] = dismissal["requestId"].clone();
    let (status, refused) = call(&app, "POST", &path, &operator, Some(reused)).await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(refused["error"], "request_id_reused");
}
