//! Router-backed PostgreSQL integration tests for IAN-75:
//! evidence retention rules, preview, deletion-to-tombstone execution, capability-gated legal
//! holds, immutable redacted derivatives, engagement restricted export, per-record auditor
//! withdrawal, offline handoff verification after original deletion, DSR erasure legal-basis
//! handling, Activity log hygiene, cross-workspace isolation, concurrency, and paused installations.

use std::{collections::BTreeSet, io::Cursor, panic::AssertUnwindSafe, path::Path};

use axum::{
    Extension, Router,
    body::{Body, to_bytes},
    http::{Method, Request, StatusCode, header},
};
use chrono::{DateTime, Utc};
use futures_util::FutureExt;
use open_compliance_core::canonical_json::{
    sha256_hex as sha256_hex_bytes, sha256_prefixed as sha256_prefixed_bytes,
};
use serde_json::{Value, json};
use sqlx::{PgPool, postgres::PgPoolOptions};
use tempfile::TempDir;
use tower::ServiceExt;
use url::Url;

use super::*;
use crate::{
    AppState,
    access::{self, AccessPolicy, Role},
    capabilities::Preset,
    evidence_documents::settings::DocumentLimits,
    evidence_store::EvidenceStore,
    handoff_package, installation_identity,
};

mod concurrency;
mod cross_references;
mod dsr_erasure;
mod engine;
mod legal_holds;
mod lock_order;
mod redactions;
mod restricted_export;
mod rules;
mod withdrawal;

const MAIN_DATABASE: &str = "OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL";

const ORIGIN: &str = "http://127.0.0.1:3000";

/// Serializes global `job::run_once` calls (which scan every workspace with a retention rule
/// across the shared test database) against all other shared-DB retention tests. Non-job tests
/// take the shared lock so they still run concurrently with each other. A PostgreSQL advisory
/// lock rather than an in-process one, so the turn also holds when each test runs in its own
/// process (cargo-nextest).
async fn job_run_once_turn(exclusive: bool) -> sqlx::PgConnection {
    use sqlx::Connection as _;
    let url = std::env::var(MAIN_DATABASE).unwrap();
    let options = url
        .parse::<sqlx::postgres::PgConnectOptions>()
        .unwrap()
        .options([("lock_timeout", "0")]);
    let mut connection = sqlx::PgConnection::connect_with(&options).await.unwrap();
    let statement = if exclusive {
        "SELECT pg_advisory_lock(hashtext($1))"
    } else {
        "SELECT pg_advisory_lock_shared(hashtext($1))"
    };
    sqlx::query(statement)
        .bind("evidence-retention-job-run-once")
        .execute(&mut connection)
        .await
        .unwrap();
    connection
}

const PDF_ORIGINAL: &[u8] =
    b"%PDF-1.7 synthetic evidence original payload SENTINEL_DOC_CONTENT_XYZ";

const PDF_REDACTED: &[u8] = b"%PDF-1.7 synthetic evidence redacted copy without personal data";

const PDF_SECOND: &[u8] = b"%PDF-1.7 synthetic second evidence document payload";

const PDF_REPORT: &[u8] = b"%PDF-1.7 synthetic external penetration test report file";

async fn test_pool() -> PgPool {
    crate::test_support::connect_and_migrate_env(MAIN_DATABASE).await
}

fn build_state(pool: PgPool, store: Option<EvidenceStore>) -> AppState {
    AppState {
        pool,
        evidence_store: store,
        access: AccessPolicy::new(ORIGIN, false, false).unwrap(),
        oidc: None,
        github: None,
    }
}

fn build_signed_app(pool: PgPool) -> (TempDir, EvidenceStore, Router) {
    let dir = TempDir::new().unwrap();
    let store = EvidenceStore::create(dir.path().join("evidence")).unwrap();
    let app =
        handoff_package::signed_app(build_state(pool, Some(store.clone())), Path::new("unused"));
    (dir, store, app)
}

fn build_signed_app_with_limits(
    pool: PgPool,
    limits: DocumentLimits,
) -> (TempDir, EvidenceStore, Router) {
    let dir = TempDir::new().unwrap();
    let store = EvidenceStore::create(dir.path().join("evidence")).unwrap();
    let app =
        handoff_package::signed_app(build_state(pool, Some(store.clone())), Path::new("unused"))
            .layer(Extension(limits));
    (dir, store, app)
}

async fn sign_in_as(
    pool: &PgPool,
    app: &Router,
    workspace: &str,
    member: &str,
    role: Role,
    presets: &[Preset],
) -> String {
    let code = crate::members::codes::issue_code(pool, workspace, member, role, None)
        .await
        .unwrap();
    if role == Role::Operator && !presets.is_empty() {
        sqlx::query(
            "UPDATE workspace_members SET presets = $3
             WHERE workspace_id = $1 AND member_id = $2",
        )
        .bind(workspace)
        .bind(member)
        .bind(presets)
        .execute(pool)
        .await
        .unwrap();
    }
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

async fn raw_request(
    app: &Router,
    method: Method,
    path: &str,
    cookie: &str,
    content_type: Option<&str>,
    body: Vec<u8>,
) -> (StatusCode, axum::http::HeaderMap, Vec<u8>) {
    let mut builder = Request::builder()
        .method(method)
        .uri(path)
        .header(header::ORIGIN, ORIGIN)
        .header(header::COOKIE, cookie);
    if let Some(content_type) = content_type {
        builder = builder.header(header::CONTENT_TYPE, content_type);
    }
    let response = app
        .clone()
        .oneshot(builder.body(Body::from(body)).unwrap())
        .await
        .unwrap();
    let status = response.status();
    let headers = response.headers().clone();
    let bytes = to_bytes(response.into_body(), usize::MAX).await.unwrap();
    (status, headers, bytes.to_vec())
}

async fn send_json(
    app: &Router,
    method: Method,
    path: &str,
    cookie: &str,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let (status, _, bytes) = raw_request(
        app,
        method,
        path,
        cookie,
        body.as_ref().map(|_| "application/json"),
        body.map_or_else(Vec::new, |value| value.to_string().into_bytes()),
    )
    .await;
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

async fn send_bytes(
    app: &Router,
    method: Method,
    path: &str,
    cookie: &str,
    body: Option<Value>,
) -> (StatusCode, Vec<u8>) {
    let (status, _, bytes) = raw_request(
        app,
        method,
        path,
        cookie,
        body.as_ref().map(|_| "application/json"),
        body.map_or_else(Vec::new, |value| value.to_string().into_bytes()),
    )
    .await;
    (status, bytes)
}

#[allow(clippy::too_many_arguments)]
async fn upload_document(
    app: &Router,
    workspace: &str,
    member: &str,
    cookie: &str,
    request_id: &str,
    title: &str,
    file_name: &str,
    content_type: &str,
    bytes: &[u8],
) -> String {
    let uri = format!(
        "/api/documents?workspaceId={workspace}&memberId={member}&requestId={request_id}\
         &title={title}&classification=confidential&ownerMemberId={member}\
         &fileName={file_name}&sha256={}",
        sha256_prefixed_bytes(bytes)
    );
    let (status, _, body) = raw_request(
        app,
        Method::POST,
        &uri,
        cookie,
        Some(content_type),
        bytes.to_vec(),
    )
    .await;
    let parsed: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(status, StatusCode::CREATED, "{parsed}");
    parsed["document"]["id"].as_str().unwrap().to_owned()
}

async fn create_control(
    app: &Router,
    workspace: &str,
    member: &str,
    cookie: &str,
    request_id: &str,
    title: &str,
) -> String {
    let (status, body) = send_json(
        app,
        Method::POST,
        "/api/controls",
        cookie,
        Some(json!({
            "workspaceId": workspace,
            "memberId": member,
            "requestId": request_id,
            "title": title,
            "objective": "Ensure production evidence stays retained while pinned.",
            "scope": "Production",
            "ownerMemberId": member,
            "applicability": "applicable",
            "nextReviewOn": "2030-03-01",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    body["control"]["id"].as_str().unwrap().to_owned()
}

#[allow(clippy::too_many_arguments)]
async fn revise_control(
    app: &Router,
    workspace: &str,
    member: &str,
    cookie: &str,
    control_id: &str,
    expected_revision: i32,
    request_id: &str,
    title: &str,
) {
    let (status, body) = send_json(
        app,
        Method::POST,
        &format!("/api/controls/{control_id}/revisions"),
        cookie,
        Some(json!({
            "workspaceId": workspace,
            "memberId": member,
            "requestId": request_id,
            "expectedRevision": expected_revision,
            "title": title,
            "objective": "Ensure production evidence stays retained while pinned.",
            "scope": format!("Production rev {}", expected_revision + 1),
            "ownerMemberId": member,
            "applicability": "applicable",
            "nextReviewOn": "2030-03-01",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    assert_eq!(body["control"]["revision"], expected_revision + 1);
}

#[allow(clippy::too_many_arguments)]
async fn pin_document(
    app: &Router,
    workspace: &str,
    member: &str,
    cookie: &str,
    control_id: &str,
    document_id: &str,
    version: i32,
    request_id: &str,
) -> String {
    let (status, body) = send_json(
        app,
        Method::POST,
        &format!("/api/controls/{control_id}/document-pins"),
        cookie,
        Some(json!({
            "workspaceId": workspace,
            "memberId": member,
            "requestId": request_id,
            "expectedRevision": 1,
            "documentId": document_id,
            "version": version,
            "evidenceOn": "2026-01-12",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    body["pin"]["id"].as_str().unwrap().to_owned()
}

async fn insert_check_with_observation(
    pool: &PgPool,
    workspace: &str,
    check_id: &str,
    checked_at: &str,
    observation_detail: &str,
) {
    sqlx::query(
        "INSERT INTO checks
             (workspace_id, id, title, description, repository, checked_at, status, rule)
         VALUES ($1, $2, 'Branch protection check', 'Synthetic check description',
                 'acme/payroll-service', $3::timestamptz, 'passed', 'change-approval')",
    )
    .bind(workspace)
    .bind(check_id)
    .bind(checked_at)
    .execute(pool)
    .await
    .unwrap();

    sqlx::query(
        "INSERT INTO observations
             (workspace_id, id, check_id, label, detail, recorded_at, source)
         VALUES ($1, $2, $3, 'PR author', $4, $5::timestamptz,
                 'https://github.com/acme/payroll-service/pull/42')",
    )
    .bind(workspace)
    .bind(format!("obs-{check_id}"))
    .bind(check_id)
    .bind(observation_detail)
    .bind(checked_at)
    .execute(pool)
    .await
    .unwrap();
}

async fn fetch_check_revision_digest(app: &Router, cookie: &str, check_id: &str) -> String {
    let (status, review) = send_json(
        app,
        Method::GET,
        &format!("/api/checks/{check_id}/review"),
        cookie,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{review}");
    review["evidenceRevisionDigest"]
        .as_str()
        .unwrap()
        .to_owned()
}

async fn release_engagement(
    app: &Router,
    workspace: &str,
    member: &str,
    cookie: &str,
    engagement_id: &str,
) {
    let (status, body) = send_json(
        app,
        Method::POST,
        &format!("/api/audit-engagements/{engagement_id}/release"),
        cookie,
        Some(json!({ "workspaceId": workspace, "memberId": member })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
}

async fn complete_engagement(
    app: &Router,
    workspace: &str,
    member: &str,
    cookie: &str,
    engagement_id: &str,
) {
    let (status, body) = send_json(
        app,
        Method::POST,
        &format!("/api/audit-engagements/{engagement_id}/complete"),
        cookie,
        Some(json!({ "workspaceId": workspace, "memberId": member })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
}

async fn list_all_activity(app: &Router, cookie: &str) -> Vec<Value> {
    let mut events = Vec::new();
    let mut cursor: Option<String> = None;
    loop {
        let uri = match &cursor {
            Some(before) => format!("/api/workspace/activity?before={before}"),
            None => "/api/workspace/activity".to_owned(),
        };
        let (status, page) = send_json(app, Method::GET, &uri, cookie, None).await;
        assert_eq!(status, StatusCode::OK, "{page}");
        let batch = page["events"].as_array().unwrap();
        events.extend(batch.iter().cloned());
        match page["nextBefore"].as_str() {
            Some(next) if !batch.is_empty() => cursor = Some(next.to_owned()),
            _ => break,
        }
    }
    events
}

/// Rewrites one named entry inside a ZIP archive to simulate post-export tampering.
fn tamper_zip_entry(zip_bytes: &[u8], target_name: &str, replacement: &[u8]) -> Vec<u8> {
    let mut entries = handoff_package::test_support::files(zip_bytes);
    for (name, content) in &mut entries {
        if name == target_name {
            *content = replacement.to_vec();
        }
    }
    handoff_package::test_support::archive(&entries)
}

fn read_zip_json(zip_bytes: &[u8], entry_name: &str) -> Value {
    let entries = handoff_package::test_support::files(zip_bytes);
    let (_, content) = entries
        .iter()
        .find(|(name, _)| name == entry_name)
        .unwrap_or_else(|| panic!("{entry_name} not found in archive"));
    serde_json::from_slice(content).unwrap()
}

struct IsolatedDb {
    pool: PgPool,
    admin_url: String,
    db_name: String,
}

impl IsolatedDb {
    async fn create() -> Self {
        let base_url = std::env::var(MAIN_DATABASE).unwrap();
        let mut parsed = Url::parse(&base_url).unwrap();
        parsed.set_path("/postgres");
        let admin_url = parsed.to_string();

        let suffix = &access::random_token().unwrap()[..16];
        let db_name = format!("oc_ian75_{suffix}");
        let admin_pool = crate::test_support::connect_test_pool(&admin_url).await;
        sqlx::query(sqlx::AssertSqlSafe(format!(
            r#"CREATE DATABASE "{db_name}""#
        )))
        .execute(&admin_pool)
        .await
        .unwrap();
        admin_pool.close().await;

        let mut db_parsed = Url::parse(&base_url).unwrap();
        db_parsed.set_path(&format!("/{db_name}"));
        let pool = PgPoolOptions::new()
            .max_connections(5)
            .connect_with(crate::test_support::test_connect_options(
                db_parsed.as_str(),
            ))
            .await
            .unwrap();
        open_compliance_migrations::MIGRATOR
            .run(&pool)
            .await
            .unwrap();

        Self {
            pool,
            admin_url,
            db_name,
        }
    }

    async fn cleanup(self) {
        self.pool.close().await;
        if let Ok(admin_pool) = crate::test_support::connect_test_pool_result(&self.admin_url).await
        {
            let _ = sqlx::query(
                "SELECT pg_terminate_backend(pid)
                 FROM pg_stat_activity
                 WHERE datname = $1 AND pid <> pg_backend_pid()",
            )
            .bind(&self.db_name)
            .execute(&admin_pool)
            .await;
            let _ = sqlx::query(sqlx::AssertSqlSafe(format!(
                r#"DROP DATABASE IF EXISTS "{}""#,
                self.db_name
            )))
            .execute(&admin_pool)
            .await;
            admin_pool.close().await;
        }
    }
}

async fn insert_custom_rule_with_result(
    pool: &PgPool,
    workspace: &str,
    rule_id: &str,
    check_id: &str,
    subject: &str,
    checked_at: &str,
) {
    let public_id = &access::random_token().unwrap()[..16];
    let token_id: i64 = sqlx::query_scalar(
        "INSERT INTO api_tokens
             (workspace_id, public_id, secret_digest, name, scopes, created_by_member_id,
              expires_at, request_id)
         VALUES ($1, $2, decode(repeat('ab', 32), 'hex'), 'CI reporter',
                 ARRAY['custom_rule_push']::text[], 'operator',
                 statement_timestamp() + interval '30 days', $3)
         RETURNING id",
    )
    .bind(workspace)
    .bind(public_id)
    .bind(format!("tok-{check_id}"))
    .fetch_one(pool)
    .await
    .unwrap();

    sqlx::query(
        "INSERT INTO custom_rules
             (workspace_id, id, title, description, passes_when, fails_when, cadence_hours,
              created_by_member_id, request_id)
         VALUES ($1, $2, 'Backup restore verification', 'Verifies encrypted backup restores.',
                 'Latest backup restored cleanly.', 'Restore failed or stale.', 24,
                 'operator', $3)
         ON CONFLICT (workspace_id, id) DO NOTHING",
    )
    .bind(workspace)
    .bind(rule_id)
    .bind(format!("rule-{rule_id}"))
    .execute(pool)
    .await
    .unwrap();

    sqlx::query(
        "INSERT INTO checks
             (workspace_id, id, title, description, repository, checked_at, status, rule)
         VALUES ($1, $2, $3, 'Self-reported custom rule check', $4, $5::timestamptz, 'passed', $6)",
    )
    .bind(workspace)
    .bind(check_id)
    .bind(format!("Custom check {subject}"))
    .bind(subject)
    .bind(checked_at)
    .bind(rule_id)
    .execute(pool)
    .await
    .unwrap();

    sqlx::query(
        "INSERT INTO observations
             (workspace_id, id, check_id, label, detail, recorded_at, source)
         VALUES ($1, $2, $3, 'Subject', $4, $5::timestamptz, 'ci://custom-runner')",
    )
    .bind(workspace)
    .bind(format!("obs-{check_id}"))
    .bind(check_id)
    .bind(format!("Reported for {subject}"))
    .bind(checked_at)
    .execute(pool)
    .await
    .unwrap();

    sqlx::query(
        "INSERT INTO custom_rule_results
             (workspace_id, check_id, rule_id, api_token_id, idempotency_key, request_digest,
              subject, reported_outcome, observed_at, coverage, coverage_reason)
         VALUES ($1, $2, $3, $4, $5, decode(repeat('cd', 32), 'hex'), $6,
                 'passed'::check_status, $7::timestamptz, 'incomplete', 'Payroll export scope')",
    )
    .bind(workspace)
    .bind(check_id)
    .bind(rule_id)
    .bind(token_id)
    .bind(format!("key-{check_id}"))
    .bind(subject)
    .bind(checked_at)
    .execute(pool)
    .await
    .unwrap();
}

/// Deterministically waits (without wall-clock sleeps) until PostgreSQL reports that a query
/// running on another session is blocked by `holder_pid`, or until `task` finishes early.
/// Returns `true` if `holder_pid` was observed blocking a waiter, `false` if `task` finished
/// without blocking on `holder_pid`.
async fn wait_for_pg_blocker<T>(
    pool: &PgPool,
    holder_pid: i32,
    task: &tokio::task::JoinHandle<T>,
) -> bool {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    while std::time::Instant::now() < deadline {
        let blocked: bool = sqlx::query_scalar(
            "SELECT EXISTS (
                 SELECT 1
                 FROM pg_locks
                 WHERE NOT granted
                   AND $1 = ANY(pg_blocking_pids(pid))
             )",
        )
        .bind(holder_pid)
        .fetch_one(pool)
        .await
        .unwrap();
        if blocked {
            return true;
        }
        if task.is_finished() {
            return false;
        }
        tokio::task::yield_now().await;
    }
    panic!("timed out waiting for PostgreSQL backend pid {holder_pid} to block concurrent task");
}

fn deterministic_github_capture() -> crate::github_transport::Capture {
    use std::num::NonZeroU64;

    use crate::github_approval::{ApprovalSnapshot, CommitSha, Review, ReviewState};

    let head =
        Some(CommitSha::try_from("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".to_owned()).unwrap());
    let ts = |secs: i64| DateTime::from_timestamp(1_764_000_000 + secs, 0).unwrap();
    crate::github_transport::Capture {
        repository_id: Some(NonZeroU64::new(901).unwrap()),
        snapshot: ApprovalSnapshot {
            author_id: Some(NonZeroU64::new(11).unwrap()),
            merged_at: Some(ts(20)),
            head_sha: head.clone(),
            reviews_complete: true,
            dismissal_history_complete: true,
            reviews: Some(vec![Review {
                id: Some(NonZeroU64::new(33).unwrap()),
                reviewer_id: Some(NonZeroU64::new(22).unwrap()),
                reviewer_login: Some("alice-reviewer".to_owned()),
                submitted_at: Some(ts(10)),
                state: Some(ReviewState::Approved),
                commit_sha: head,
            }]),
            dismissals: Some(Vec::new()),
        },
        review_failure: None,
        dismissal_failure: None,
    }
}
