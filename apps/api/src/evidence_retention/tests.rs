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
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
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

const MAIN_DATABASE: &str = "OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL";
const ORIGIN: &str = "http://127.0.0.1:3000";

/// Serializes global `job::run_once` calls (which scan every workspace with a retention rule
/// across the shared test database) against all other shared-DB retention tests. Non-job tests
/// take a shared read guard so they still run concurrently with each other.
static JOB_RUN_ONCE_GUARD: tokio::sync::RwLock<()> = tokio::sync::RwLock::const_new(());

const PDF_ORIGINAL: &[u8] =
    b"%PDF-1.7 synthetic evidence original payload SENTINEL_DOC_CONTENT_XYZ";
const PDF_REDACTED: &[u8] = b"%PDF-1.7 synthetic evidence redacted copy without personal data";
const PDF_SECOND: &[u8] = b"%PDF-1.7 synthetic second evidence document payload";
const PDF_REPORT: &[u8] = b"%PDF-1.7 synthetic external penetration test report file";

fn sha256_hex_bytes(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

fn sha256_prefixed_bytes(bytes: &[u8]) -> String {
    format!("sha256:{}", sha256_hex_bytes(bytes))
}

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
        sqlx::query(&format!(r#"CREATE DATABASE "{db_name}""#))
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
            let _ = sqlx::query(&format!(r#"DROP DATABASE IF EXISTS "{}""#, self.db_name))
                .execute(&admin_pool)
                .await;
            admin_pool.close().await;
        }
    }
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn ac1_rules_start_unset_populate_existing_and_new_records_preview_and_preserve_check_digest()
{
    let _job_guard = JOB_RUN_ONCE_GUARD.read().await;
    let pool = test_pool().await;
    let (_dir, _store, app) = build_signed_app(pool.clone());
    let workspace = access::random_token().unwrap();

    // Operator with both Administrator + ComplianceManager (default unchanged operator).
    let operator = sign_in_as(&pool, &app, &workspace, "operator", Role::Operator, &[]).await;

    // 1. All 4 evidence classes start unset (retentionDays: null, no invented defaults).
    let (status, overview) = send_json(
        &app,
        Method::GET,
        "/api/retention/overview",
        &operator,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{overview}");
    assert_eq!(overview["canConfigureRetention"], true);
    assert_eq!(overview["canManageLegalHolds"], true);
    assert_eq!(overview["activeHoldCount"], 0);
    assert_eq!(overview["tombstoneCount"], 0);
    assert!(overview["lastRun"].is_null());
    let rules = overview["rules"].as_array().unwrap();
    assert_eq!(rules.len(), 4);
    for rule in rules {
        assert!(
            rule["retentionDays"].is_null(),
            "expected unset default retentionDays: {rule}"
        );
    }

    // 2. Seed pre-existing records across all 4 classes BEFORE configuring any rules.
    insert_check_with_observation(
        &pool,
        &workspace,
        "chk-existing",
        "2026-01-10T12:00:00Z",
        "alice@example.com approved PR #42",
    )
    .await;
    let digest_before = fetch_check_revision_digest(&app, &operator, "chk-existing").await;

    let control_id =
        create_control(&app, &workspace, "operator", &operator, "ctrl-1", "AC-2").await;
    let pinned_doc = upload_document(
        &app,
        &workspace,
        "operator",
        &operator,
        "doc-pinned",
        "PinnedDoc",
        "pinned.pdf",
        "application/pdf",
        PDF_ORIGINAL,
    )
    .await;
    pin_document(
        &app,
        &workspace,
        "operator",
        &operator,
        &control_id,
        &pinned_doc,
        1,
        "pin-1",
    )
    .await;
    let unpinned_doc = upload_document(
        &app,
        &workspace,
        "operator",
        &operator,
        "doc-unpinned",
        "UnpinnedDoc",
        "unpinned.pdf",
        "application/pdf",
        PDF_SECOND,
    )
    .await;

    // Pre-existing people records: deactivated member, google admin, hr roster.
    sqlx::query(
        "INSERT INTO workspace_member_profiles
             (workspace_id, member_id, display_name, contact_email, deactivated_at)
         VALUES ($1, 'former-user', 'Former Person', 'former@example.com', '2026-01-05T00:00:00Z')",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO google_admin_accounts
             (workspace_id, user_id, primary_email, full_name, read_at)
         VALUES ($1, 'gadmin-1', 'gadmin@example.com', 'Google Admin', '2026-01-05T00:00:00Z')",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO hr_rosters (workspace_id, provider, as_of, complete, roster)
         VALUES ($1, 'rippling', '2026-01-05T00:00:00Z', true, '{\"employees\":[]}'::jsonb)",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();

    // 3. Configure 30-day retention rules on all 4 classes; existing records immediately get dates.
    for class in [
        "connector_receipts",
        "uploaded_documents",
        "people_records",
        "activity_log",
    ] {
        let (status, updated) = send_json(
            &app,
            Method::PUT,
            &format!("/api/retention/rules/{class}"),
            &operator,
            Some(json!({
                "workspaceId": workspace,
                "memberId": "operator",
                "retentionDays": 30,
                "reason": "Annual retention policy setup",
            })),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{class}: {updated}");
        assert_eq!(updated["rule"]["retentionDays"], 30);
        assert!(
            updated["updatedRecordCount"].as_i64().unwrap() >= 1,
            "expected existing rows updated for {class}: {updated}"
        );
    }

    // 4. Verify retentionDueAt surfaces on all 4 classes AND Check serialization/digest is intact!
    let (status, check_detail) = send_json(
        &app,
        Method::GET,
        "/api/checks/chk-existing",
        &operator,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{check_detail}");
    assert!(
        check_detail["retentionDueAt"].is_string(),
        "expected sibling retentionDueAt on CheckDetail: {check_detail}"
    );
    assert!(
        check_detail["check"].get("retentionDueAt").is_none(),
        "checks::Check MUST never carry mutable retentionDueAt: {check_detail}"
    );
    let digest_after = fetch_check_revision_digest(&app, &operator, "chk-existing").await;
    assert_eq!(
        digest_before, digest_after,
        "configuring retention rules must never change evidenceRevisionDigest"
    );

    let (status, doc_detail) = send_json(
        &app,
        Method::GET,
        &format!("/api/documents/{pinned_doc}"),
        &operator,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{doc_detail}");
    assert!(doc_detail["versions"][0]["retentionDueAt"].is_string());

    let (status, members_resp) =
        send_json(&app, Method::GET, "/api/members", &operator, None).await;
    assert_eq!(status, StatusCode::OK, "{members_resp}");
    let activity = list_all_activity(&app, &operator).await;
    assert!(
        activity.iter().any(|ev| ev["retentionDueAt"].is_string()),
        "expected retentionDueAt on activity events"
    );

    // 5. Newly created records in all 4 classes automatically receive retention_due_at via triggers.
    insert_check_with_observation(
        &pool,
        &workspace,
        "chk-new-trigger",
        "2030-01-01T00:00:00Z",
        "fresh check observation",
    )
    .await;
    let new_doc = upload_document(
        &app,
        &workspace,
        "operator",
        &operator,
        "doc-new-trigger",
        "NewTriggerDoc",
        "new.pdf",
        "application/pdf",
        PDF_ORIGINAL,
    )
    .await;
    sqlx::query(
        "INSERT INTO google_admin_accounts
             (workspace_id, user_id, primary_email, full_name, read_at)
         VALUES ($1, 'gadmin-new', 'newadmin@example.com', 'New Admin', '2030-01-01T00:00:00Z')",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();

    let (status, new_chk_status) = send_json(
        &app,
        Method::GET,
        "/api/retention/records/connector_receipts/chk-new-trigger/status",
        &operator,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{new_chk_status}");
    assert_eq!(new_chk_status["retentionDueAt"], "2030-01-31T00:00:00Z");

    let (status, new_doc_status) = send_json(
        &app,
        Method::GET,
        &format!("/api/retention/records/uploaded_documents/{new_doc}:v1/status"),
        &operator,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{new_doc_status}");
    assert!(new_doc_status["retentionDueAt"].is_string());

    let (status, new_people_status) = send_json(
        &app,
        Method::GET,
        "/api/retention/records/people_records/google_admin:gadmin-new/status",
        &operator,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{new_people_status}");
    assert_eq!(new_people_status["retentionDueAt"], "2030-01-31T00:00:00Z");

    // 6. Per-record status surfaces active holders EVEN BEFORE expiration.
    let (status, pinned_status) = send_json(
        &app,
        Method::GET,
        &format!("/api/retention/records/uploaded_documents/{pinned_doc}:v1/status"),
        &operator,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{pinned_status}");
    assert!(
        pinned_status["blockers"]
            .as_array()
            .unwrap()
            .iter()
            .any(|b| b["kind"] == "control_pin"),
        "expected control_pin blocker before expiration: {pinned_status}"
    );

    let (status, active_member_status) = send_json(
        &app,
        Method::GET,
        "/api/retention/records/people_records/member:operator/status",
        &operator,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{active_member_status}");
    assert!(
        active_member_status["blockers"]
            .as_array()
            .unwrap()
            .iter()
            .any(|b| b["kind"] == "active_member"),
        "expected active_member blocker: {active_member_status}"
    );

    // 7. Backdate timestamps so pinned & unpinned docs are past due, verify preview names holders
    //    and performs ZERO mutations.
    sqlx::query(
        "UPDATE evidence_document_versions
         SET uploaded_at = '2025-01-01T00:00:00Z', retention_due_at = '2025-01-31T00:00:00Z'
         WHERE workspace_id = $1 AND document_id IN ($2, $3)",
    )
    .bind(&workspace)
    .bind(pinned_doc.parse::<i64>().unwrap())
    .bind(unpinned_doc.parse::<i64>().unwrap())
    .execute(&pool)
    .await
    .unwrap();

    let (status, preview) = send_json(
        &app,
        Method::GET,
        "/api/retention/preview?evidenceClass=uploaded_documents",
        &operator,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{preview}");
    assert_eq!(preview["eligibleCount"], 1, "{preview}");
    assert_eq!(preview["heldCount"], 1, "{preview}");
    assert_eq!(
        preview["eligible"][0]["recordId"],
        format!("{unpinned_doc}:v1")
    );
    assert_eq!(
        preview["eligible"][0]["originalDigest"],
        sha256_prefixed_bytes(PDF_SECOND)
    );
    assert_eq!(preview["held"][0]["recordId"], format!("{pinned_doc}:v1"));
    assert_eq!(preview["held"][0]["blockers"][0]["kind"], "control_pin");

    let tombstone_count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM evidence_retention_tombstones WHERE workspace_id = $1",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(tombstone_count, 0, "preview must perform zero mutations");

    // 8. Clearing a rule resets retention_due_at to NULL on existing non-tombstoned rows.
    let (status, cleared) = send_json(
        &app,
        Method::PUT,
        "/api/retention/rules/connector_receipts",
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "retentionDays": null,
            "reason": "Pause connector receipt retention",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{cleared}");
    assert!(cleared["rule"]["retentionDays"].is_null());
    let (status, chk_after_clear) = send_json(
        &app,
        Method::GET,
        "/api/checks/chk-existing",
        &operator,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(chk_after_clear.get("retentionDueAt").is_none());
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn ac2_retention_run_deletes_eligible_removes_blobs_skips_held_and_verifies_references() {
    let pool = test_pool().await;
    let (_dir, store, app) = build_signed_app(pool.clone());
    let workspace = access::random_token().unwrap();
    let operator = sign_in_as(&pool, &app, &workspace, "operator", Role::Operator, &[]).await;
    let _reviewer = sign_in_as(&pool, &app, &workspace, "auditor", Role::Reviewer, &[]).await;

    let control_id = create_control(
        &app,
        &workspace,
        "operator",
        &operator,
        "ctrl-hold",
        "SOC2-CC6",
    )
    .await;

    // --- Uploaded documents: 1 eligible, 4 held (control pin, open engagement, trust center, legal hold) ---
    let eligible_doc_bytes =
        format!("%PDF-1.7 unique eligible bytes for deletion {workspace}").into_bytes();
    let eligible_doc = upload_document(
        &app,
        &workspace,
        "operator",
        &operator,
        "doc-elig",
        "EligibleDoc",
        "eligible.pdf",
        "application/pdf",
        &eligible_doc_bytes,
    )
    .await;
    let eligible_doc_hex = sha256_hex_bytes(&eligible_doc_bytes);

    let pinned_doc = upload_document(
        &app,
        &workspace,
        "operator",
        &operator,
        "doc-pin",
        "PinnedDoc",
        "pinned.pdf",
        "application/pdf",
        b"%PDF-1.7 unique pinned bytes held by control 002",
    )
    .await;
    pin_document(
        &app,
        &workspace,
        "operator",
        &operator,
        &control_id,
        &pinned_doc,
        1,
        "pin-doc-2",
    )
    .await;

    let open_eng_doc = upload_document(
        &app,
        &workspace,
        "operator",
        &operator,
        "doc-eng",
        "OpenEngDoc",
        "open-eng.pdf",
        "application/pdf",
        b"%PDF-1.7 unique bytes held by open engagement 003",
    )
    .await;
    let open_eng_pin = pin_document(
        &app,
        &workspace,
        "operator",
        &operator,
        &control_id,
        &open_eng_doc,
        1,
        "pin-doc-3",
    )
    .await;

    let tc_doc = upload_document(
        &app,
        &workspace,
        "operator",
        &operator,
        "doc-tc",
        "TrustCenterDoc",
        "tc.pdf",
        "application/pdf",
        b"%PDF-1.7 unique bytes held by active trust center 004",
    )
    .await;
    let tc_hex = sha256_hex_bytes(b"%PDF-1.7 unique bytes held by active trust center 004");
    sqlx::query(
        "INSERT INTO trust_center_documents
             (workspace_id, id, document_id, document_version, content_digest,
              public_title, published_by_member_id, request_id)
         VALUES ($1, 'tc-pub-1', $2, 1, $3, 'SOC 2 Report', 'operator', 'tc-req-1')",
    )
    .bind(&workspace)
    .bind(tc_doc.parse::<i64>().unwrap())
    .bind(&tc_hex)
    .execute(&pool)
    .await
    .unwrap();

    let held_doc = upload_document(
        &app,
        &workspace,
        "operator",
        &operator,
        "doc-hold",
        "LegalHoldDoc",
        "legal-hold.pdf",
        "application/pdf",
        b"%PDF-1.7 unique bytes held by legal hold 005",
    )
    .await;
    let (status, hold_resp) = send_json(
        &app,
        Method::POST,
        "/api/retention/legal-holds",
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "hold-doc-5",
            "evidenceClass": "uploaded_documents",
            "recordId": format!("{held_doc}:v1"),
            "title": "Litigation Matter 2026-01",
            "reason": "Preserve uploaded evidence pending counsel review",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{hold_resp}");

    // --- Connector receipts: 2 eligible (1 plain + 1 completed engagement w/ github_population), 2 held ---
    insert_check_with_observation(
        &pool,
        &workspace,
        "chk-elig-1",
        "2025-01-10T00:00:00Z",
        "personal.email.elig1@example.com merged PR",
    )
    .await;
    let capture_blob_1 =
        format!(r#"{{"pr":101,"ws":"{workspace}","author":"personal.email.elig1@example.com"}}"#)
            .into_bytes();
    let capture_digest_1 = store.write(capture_blob_1).await.unwrap();
    sqlx::query(
        "INSERT INTO github_change_captures (workspace_id, check_id, record, artifact_digest)
         VALUES ($1, 'chk-elig-1', NULL, $2)",
    )
    .bind(&workspace)
    .bind(&capture_digest_1)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO connector_check_records
             (workspace_id, check_id, provider, rule_id, rule_version, target_id, target_name,
              coverage, coverage_reasons, record)
         VALUES ($1, 'chk-elig-1', 'github', 'change-approval', '1', 'repo-1', 'acme/payroll',
                 'complete', '{}', '{\"email\":\"personal.email.elig1@example.com\"}'::jsonb)",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();

    // Eligible check 2 in a COMPLETED engagement WITH audit_engagement_github_population FK!
    insert_check_with_observation(
        &pool,
        &workspace,
        "chk-elig-pop",
        "2026-01-12T00:00:00Z",
        "pop.author@example.com merged PR #202",
    )
    .await;
    let pop_digest = fetch_check_revision_digest(&app, &operator, "chk-elig-pop").await;

    // Completed engagement selecting chk-elig-pop.
    let (status, completed_eng) = send_json(
        &app,
        Method::POST,
        "/api/audit-engagements",
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "eng-completed",
            "title": "Completed Engagement",
            "periodFrom": "2026-01-01",
            "periodUntil": "2026-01-31",
            "accessStartsOn": "2026-01-01",
            "accessEndsOn": "2999-12-31",
            "reviewerMemberId": "auditor",
            "selections": [
                { "kind": "check", "checkId": "chk-elig-pop", "evidenceRevisionDigest": pop_digest }
            ],
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{completed_eng}");
    let completed_eng_id = completed_eng["id"].as_str().unwrap().to_owned();
    // Attach github capture + population referencing chk-elig-pop on completed engagement.
    let capture_blob_2 =
        format!(r#"{{"pr":202,"ws":"{workspace}","author":"pop.author@example.com"}}"#)
            .into_bytes();
    let capture_digest_2 = store.write(capture_blob_2).await.unwrap();
    sqlx::query(
        "INSERT INTO github_change_captures (workspace_id, check_id, record, artifact_digest)
         VALUES ($1, 'chk-elig-pop', NULL, $2)",
    )
    .bind(&workspace)
    .bind(&capture_digest_2)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO github_collection_checkpoints
             (workspace_id, installation_id, repository_id, checkpoint)
         VALUES ($1, 1, 100, '2026-01-31T00:00:00Z')",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();
    let run_id: i64 = sqlx::query_scalar(
        "INSERT INTO github_collection_runs
             (workspace_id, installation_id, repository_id, window_from, window_until,
              captured, check_ids)
         VALUES ($1, 1, 100, '2026-01-01T00:00:00Z', '2026-01-31T00:00:00Z',
                 1, ARRAY['chk-elig-pop'])
         RETURNING id",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO audit_engagement_github_windows
             (workspace_id, engagement_id, collection_run_id, installation_id, repository_id,
              window_from, window_until, recorded_at, population_count)
         VALUES ($1, $2, $3, 1, 100, '2026-01-01T00:00:00Z', '2026-01-31T00:00:00Z',
                 '2026-01-31T00:00:00Z', 1)",
    )
    .bind(&workspace)
    .bind(&completed_eng_id)
    .bind(run_id)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO audit_engagement_github_population
             (workspace_id, engagement_id, check_id, pull_request, capture_digest)
         VALUES ($1, $2, 'chk-elig-pop', 202, $3)",
    )
    .bind(&workspace)
    .bind(&completed_eng_id)
    .bind(format!("sha256:{capture_digest_2}"))
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO audit_engagement_github_samples
             (workspace_id, engagement_id, check_id, evidence_revision_digest)
         VALUES ($1, $2, 'chk-elig-pop', $3)",
    )
    .bind(&workspace)
    .bind(&completed_eng_id)
    .bind(&pop_digest)
    .execute(&pool)
    .await
    .unwrap();
    complete_engagement(&app, &workspace, "operator", &operator, &completed_eng_id).await;

    // Held check 3 (linked to control) and held check 4 (selected in open engagement).
    insert_check_with_observation(
        &pool,
        &workspace,
        "chk-ctrl-held",
        "2025-01-10T00:00:00Z",
        "held by control link",
    )
    .await;
    let ctrl_chk_digest = fetch_check_revision_digest(&app, &operator, "chk-ctrl-held").await;
    let (status, link_resp) = send_json(
        &app,
        Method::POST,
        &format!("/api/controls/{control_id}/evidence-links"),
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "expectedRevision": 1,
            "checkId": "chk-ctrl-held",
            "evidenceRevisionDigest": ctrl_chk_digest,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{link_resp}");

    insert_check_with_observation(
        &pool,
        &workspace,
        "chk-eng-held",
        "2026-01-12T00:00:00Z",
        "held by open engagement",
    )
    .await;
    let eng_chk_digest = fetch_check_revision_digest(&app, &operator, "chk-eng-held").await;
    let (status, open_eng) = send_json(
        &app,
        Method::POST,
        "/api/audit-engagements",
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "eng-open",
            "title": "Open Engagement",
            "periodFrom": "2026-01-01",
            "periodUntil": "2026-01-31",
            "accessStartsOn": "2026-01-01",
            "accessEndsOn": "2999-12-31",
            "reviewerMemberId": "auditor",
            "selections": [
                { "kind": "check", "checkId": "chk-eng-held", "evidenceRevisionDigest": eng_chk_digest }
            ],
            "documentVersionSelections": [
                { "controlId": control_id, "pinId": open_eng_pin }
            ],
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{open_eng}");
    // Verify open engagement blocker is reported on both open_eng_doc and chk-eng-held.
    let (status, open_doc_status) = send_json(
        &app,
        Method::GET,
        &format!("/api/retention/records/uploaded_documents/{open_eng_doc}:v1/status"),
        &operator,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{open_doc_status}");
    assert!(
        open_doc_status["blockers"]
            .as_array()
            .unwrap()
            .iter()
            .any(|b| b["kind"] == "open_engagement"),
        "expected open_engagement blocker on open_eng_doc: {open_doc_status}"
    );

    // --- People records: deactivated member, google admin, hr roster ---
    sqlx::query(
        "INSERT INTO workspace_member_profiles
             (workspace_id, member_id, display_name, contact_email, deactivated_at)
         VALUES ($1, 'leaver-1', 'Alice Secret', 'alice.secret@example.com', '2025-01-01T00:00:00Z')",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO google_admin_accounts
             (workspace_id, user_id, primary_email, full_name, read_at)
         VALUES ($1, 'gadmin-exp', 'gadmin.secret@example.com', 'Expired Admin', '2025-01-01T00:00:00Z')",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO hr_rosters (workspace_id, provider, as_of, complete, roster)
         VALUES ($1, 'rippling', '2025-01-01T00:00:00Z', true,
                 '{\"employees\":[{\"email\":\"hr.secret@example.com\"}]}'::jsonb)",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();

    // --- Activity log: expired event with companion evidence_lifecycle_event_details row ---
    let old_detail_id: i64 = sqlx::query_scalar(
        "INSERT INTO evidence_lifecycle_event_details
             (workspace_id, evidence_class, target_kind, target_ref, reason, metadata)
         VALUES ($1, 'activity_log', 'retention_rule', 'activity_log', 'Old rule update', '{}'::jsonb)
         RETURNING id",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    let old_event_id: i64 = sqlx::query_scalar(
        "INSERT INTO access_events
             (workspace_id, member_id, kind, lifecycle_event_id, occurred_at)
         VALUES ($1, 'operator', 'retention_rule_updated', $2, '2025-01-01T00:00:00Z')
         RETURNING id",
    )
    .bind(&workspace)
    .bind(old_detail_id)
    .fetch_one(&pool)
    .await
    .unwrap();

    // Configure 1-day retention across all 4 classes and backdate all test docs & checks.
    for class in [
        "connector_receipts",
        "uploaded_documents",
        "people_records",
        "activity_log",
    ] {
        let (status, _) = send_json(
            &app,
            Method::PUT,
            &format!("/api/retention/rules/{class}"),
            &operator,
            Some(json!({
                "workspaceId": workspace,
                "memberId": "operator",
                "retentionDays": 1,
            })),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
    }
    sqlx::query(
        "UPDATE evidence_document_versions
         SET uploaded_at = '2025-01-01T00:00:00Z', retention_due_at = '2025-01-02T00:00:00Z'
         WHERE workspace_id = $1",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "UPDATE checks
         SET retention_due_at = '2025-01-02T00:00:00Z'
         WHERE workspace_id = $1",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();

    // --- Concurrency test: holding workspace advisory lock causes 409 retention_run_in_progress ---
    {
        let mut lock_tx = pool.begin().await.unwrap();
        let locked: bool = sqlx::query_scalar(
            "SELECT pg_try_advisory_xact_lock(hashtextextended('evidence-retention:' || $1, 0))",
        )
        .bind(&workspace)
        .fetch_one(&mut *lock_tx)
        .await
        .unwrap();
        assert!(locked);

        let (status, conflict_resp) = send_json(
            &app,
            Method::POST,
            "/api/retention/run",
            &operator,
            Some(json!({
                "workspaceId": workspace,
                "memberId": "operator",
                "requestId": "ac2-run-conflict",
                "reason": "Concurrent run should conflict",
            })),
        )
        .await;
        assert_eq!(status, StatusCode::CONFLICT, "{conflict_resp}");
        assert_eq!(conflict_resp["error"], "retention_run_in_progress");
        lock_tx.rollback().await.unwrap();
    }

    // --- Run manual retention across all 4 classes ---
    let (status, run_resp) = send_json(
        &app,
        Method::POST,
        "/api/retention/run",
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "ac2-run-1",
            "reason": "Scheduled quarterly purge",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{run_resp}");
    assert_eq!(
        run_resp["deletedCount"], 7,
        "2 checks + 1 doc + 3 people + 1 event: {run_resp}"
    );
    assert_eq!(
        run_resp["heldCount"], 6,
        "2 checks + 4 docs held: {run_resp}"
    );

    // Verify stored blobs for eligible doc & eligible captures were removed from EvidenceStore!
    assert!(
        store.read(&eligible_doc_hex).await.is_err(),
        "eligible document blob must be removed from EvidenceStore"
    );
    assert!(
        store.read(&capture_digest_1).await.is_err(),
        "deleted capture blob must be removed from EvidenceStore"
    );
    assert!(
        store.read(&capture_digest_2).await.is_err(),
        "scrubbed capture blob must be removed from EvidenceStore"
    );

    // Verify personal fields scrubbed & deleted cleanly.
    let obs_count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM observations
         WHERE workspace_id = $1 AND check_id IN ('chk-elig-1', 'chk-elig-pop')",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(obs_count, 0);

    let ccr_count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM connector_check_records
         WHERE workspace_id = $1 AND check_id = 'chk-elig-1'",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(ccr_count, 0);

    // chk-elig-pop capture was scrubbed (NOT deleted) because audit_engagement_github_population references it!
    let (pop_record, pop_artifact, pop_tomb): (Value, Option<String>, Option<DateTime<Utc>>) =
        sqlx::query_as(
            "SELECT record, artifact_digest, tombstoned_at FROM github_change_captures
             WHERE workspace_id = $1 AND check_id = 'chk-elig-pop'",
        )
        .bind(&workspace)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(pop_record, json!({}));
    assert!(pop_artifact.is_none());
    assert!(pop_tomb.is_some());

    // Reading tombstoned receipt returns 409 evidence_tombstoned (NOT 500!), and re-exporting
    // completed engagement with tombstoned check succeeds with tombstoned marker (NOT 500!).
    let (status, tomb_rev) = send_json(
        &app,
        Method::GET,
        &format!(
            "/api/audit-engagements/{completed_eng_id}/checks/chk-elig-pop/revisions/{pop_digest}"
        ),
        &operator,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{tomb_rev}");
    assert_eq!(tomb_rev["error"], "evidence_tombstoned");

    let (status, reexport_zip) = send_bytes(
        &app,
        Method::POST,
        &format!("/api/audit-engagements/{completed_eng_id}/export"),
        &operator,
        Some(json!({ "workspaceId": workspace, "memberId": "operator" })),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "completed engagement re-export must not 500: {}",
        String::from_utf8_lossy(&reexport_zip)
    );
    let reexport_handoff = read_zip_json(&reexport_zip, "handoff.json");
    assert_eq!(reexport_handoff["checks"][0]["tombstoned"], true);

    // Direct download of tombstoned document returns 409 evidence_tombstoned, while detail keeps digest!
    let (status, tomb_dl) = send_json(
        &app,
        Method::GET,
        &format!("/api/documents/{eligible_doc}/versions/1/download"),
        &operator,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{tomb_dl}");
    assert_eq!(tomb_dl["error"], "evidence_tombstoned");
    let (status, tomb_doc_detail) = send_json(
        &app,
        Method::GET,
        &format!("/api/documents/{eligible_doc}"),
        &operator,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{tomb_doc_detail}");
    assert!(tomb_doc_detail["versions"][0]["tombstonedAt"].is_string());
    assert_eq!(
        tomb_doc_detail["versions"][0]["digest"],
        format!("sha256:{eligible_doc_hex}")
    );

    // People records scrubbed/deleted & orphaned lifecycle detail deleted.
    let (disp, email, prof_tomb): (Option<String>, Option<String>, Option<DateTime<Utc>>) =
        sqlx::query_as(
            "SELECT display_name, contact_email, tombstoned_at FROM workspace_member_profiles
             WHERE workspace_id = $1 AND member_id = 'leaver-1'",
        )
        .bind(&workspace)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert!(disp.is_none() && email.is_none() && prof_tomb.is_some());

    let orphan_details: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM evidence_lifecycle_event_details
         WHERE workspace_id = $1 AND id = $2",
    )
    .bind(&workspace)
    .bind(old_detail_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(
        orphan_details, 0,
        "orphaned lifecycle detail row must be deleted"
    );

    let old_event_still_there: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM access_events WHERE workspace_id = $1 AND id = $2",
    )
    .bind(&workspace)
    .bind(old_event_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(old_event_still_there, 0);

    // Verify all 4 held documents and both held checks are STILL intact & readable.
    for doc_id in [&pinned_doc, &open_eng_doc, &tc_doc, &held_doc] {
        let (status, _, _) = raw_request(
            &app,
            Method::GET,
            &format!("/api/documents/{doc_id}/versions/1/download"),
            &operator,
            None,
            Vec::new(),
        )
        .await;
        assert_eq!(
            status,
            StatusCode::OK,
            "held doc {doc_id} must remain readable"
        );
    }

    // Verify GET /api/retention/tombstones returns verifiable tombstones.
    let (status, tomb_page) = send_json(
        &app,
        Method::GET,
        "/api/retention/tombstones",
        &operator,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{tomb_page}");
    assert_eq!(tomb_page["tombstones"].as_array().unwrap().len(), 7);

    // --- Startup verify_references check (exact 5-way active reference query from lib.rs!) ---
    let active_digests: Vec<String> = sqlx::query_scalar(
        "SELECT artifact_digest FROM github_change_captures
          WHERE workspace_id = $1 AND artifact_digest IS NOT NULL AND tombstoned_at IS NULL
         UNION SELECT content_digest FROM evidence_document_versions
          WHERE workspace_id = $1 AND tombstoned_at IS NULL
         UNION SELECT content_digest FROM external_finding_report_files
          WHERE workspace_id = $1
         UNION SELECT source_sha256 FROM prowler_scan_imports
          WHERE workspace_id = $1 AND tombstoned_at IS NULL
         UNION SELECT redacted_content_digest FROM evidence_redactions
          WHERE workspace_id = $1 AND redacted_content_digest IS NOT NULL AND tombstoned_at IS NULL",
    )
    .bind(&workspace)
    .fetch_all(&pool)
    .await
    .unwrap();
    store
        .verify_references(active_digests)
        .await
        .expect("startup verify_references must pass after tombstoned blobs are removed");

    // --- Re-collection & re-activation lifecycle (no unique-key crash on second tombstoning!) ---
    sqlx::query(
        "INSERT INTO hr_rosters (workspace_id, provider, as_of, complete, roster)
         VALUES ($1, 'rippling', '2025-02-01T00:00:00Z', true, '{\"employees\":[]}'::jsonb)",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "UPDATE workspace_member_profiles
         SET display_name = 'Alice Returned', contact_email = 'alice2@example.com',
             deactivated_at = '2025-02-01T00:00:00Z', tombstoned_at = NULL
         WHERE workspace_id = $1 AND member_id = 'leaver-1'",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();

    let _job_guard = JOB_RUN_ONCE_GUARD.write().await;
    let scheduled_deleted = job::run_once(&pool, Some(&store)).await.unwrap();
    assert!(
        scheduled_deleted >= 2,
        "scheduled job must tombstone re-collected hr_roster and re-deactivated member without unique-key crash"
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn ac3_and_ac4_redacted_derivatives_and_offline_handoff_verification_survive_deletion() {
    let _job_guard = JOB_RUN_ONCE_GUARD.read().await;
    let pool = test_pool().await;
    let (_dir, store, app) = build_signed_app(pool.clone());
    let workspace = access::random_token().unwrap();
    let operator = sign_in_as(&pool, &app, &workspace, "operator", Role::Operator, &[]).await;
    let auditor = sign_in_as(&pool, &app, &workspace, "auditor", Role::Reviewer, &[]).await;

    let pdf_original = format!("%PDF-1.7 ac3-ac4 original payload {workspace}").into_bytes();
    let pdf_redacted = format!("%PDF-1.7 ac3-ac4 redacted copy {workspace}").into_bytes();
    let txt_original = format!(
        "Access audit export {workspace}\nApprover: secret.person@example.com\nResult: ok\n"
    )
    .into_bytes();

    let control_id =
        create_control(&app, &workspace, "operator", &operator, "ctrl-red", "CC7.1").await;
    let pdf_doc = upload_document(
        &app,
        &workspace,
        "operator",
        &operator,
        "doc-pdf",
        "AccessReviewPDF",
        "access-review.pdf",
        "application/pdf",
        &pdf_original,
    )
    .await;
    let pdf_pin = pin_document(
        &app,
        &workspace,
        "operator",
        &operator,
        &control_id,
        &pdf_doc,
        1,
        "pin-pdf",
    )
    .await;
    let txt_doc = upload_document(
        &app,
        &workspace,
        "operator",
        &operator,
        "doc-txt",
        "AccessReviewTXT",
        "access-review.txt",
        "text/plain",
        &txt_original,
    )
    .await;
    let txt_pin = pin_document(
        &app,
        &workspace,
        "operator",
        &operator,
        &control_id,
        &txt_doc,
        1,
        "pin-txt",
    )
    .await;

    insert_check_with_observation(
        &pool,
        &workspace,
        "chk-red",
        "2026-01-12T00:00:00Z",
        "secret.author@example.com merged commit deadbeef",
    )
    .await;
    let chk_digest = fetch_check_revision_digest(&app, &operator, "chk-red").await;

    // 1. Document file redaction (raw binary upload + query params).
    let file_red_uri = format!(
        "/api/documents/{pdf_doc}/versions/1/redactions?workspaceId={workspace}&memberId=operator\
         &requestId=red-pdf-1&fileName=access-review-redacted.pdf&sha256={}\
         &redactedFields=approver_email,employee_id&reason=Hide%20employee%20identifiers",
        sha256_prefixed_bytes(&pdf_redacted)
    );
    let (status, _, body) = raw_request(
        &app,
        Method::POST,
        &file_red_uri,
        &operator,
        Some("application/pdf"),
        pdf_redacted.clone(),
    )
    .await;
    let pdf_red: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(status, StatusCode::CREATED, "{pdf_red}");
    assert_eq!(
        pdf_red["redaction"]["originalDigest"],
        sha256_prefixed_bytes(&pdf_original)
    );
    assert_eq!(
        pdf_red["redaction"]["redactedDigest"],
        sha256_prefixed_bytes(&pdf_redacted)
    );
    assert_ne!(
        pdf_red["redaction"]["redactedDigest"],
        pdf_red["redaction"]["originalDigest"]
    );
    let pdf_red_id = pdf_red["redaction"]["id"].as_str().unwrap().to_owned();

    // Idempotent replay returns 200; unchanged bytes returns 409 redaction_unchanged.
    let (status, _, _) = raw_request(
        &app,
        Method::POST,
        &file_red_uri,
        &operator,
        Some("application/pdf"),
        pdf_redacted.clone(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let unchanged_uri = format!(
        "/api/documents/{pdf_doc}/versions/1/redactions?workspaceId={workspace}&memberId=operator\
         &requestId=red-pdf-unchanged&fileName=same.pdf&sha256={}\
         &redactedFields=email&reason=No%20change",
        sha256_prefixed_bytes(&pdf_original)
    );
    let (status, _, body) = raw_request(
        &app,
        Method::POST,
        &unchanged_uri,
        &operator,
        Some("application/pdf"),
        pdf_original.clone(),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(
        serde_json::from_slice::<Value>(&body).unwrap()["error"],
        "redaction_unchanged"
    );

    // Download redacted derivative verifies headers & bytes, while original remains untouched.
    let (status, headers, dl_bytes) = raw_request(
        &app,
        Method::GET,
        &format!("/api/documents/{pdf_doc}/versions/1/redactions/{pdf_red_id}/download"),
        &operator,
        None,
        Vec::new(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(dl_bytes, pdf_redacted);
    assert_eq!(headers["x-content-redacted"], "true");
    assert_eq!(
        headers["x-original-digest"],
        sha256_prefixed_bytes(&pdf_original)
    );
    assert_eq!(
        headers["x-redacted-digest"],
        sha256_prefixed_bytes(&pdf_redacted)
    );
    let (_, _, orig_bytes) = raw_request(
        &app,
        Method::GET,
        &format!("/api/documents/{pdf_doc}/versions/1/download"),
        &operator,
        None,
        Vec::new(),
    )
    .await;
    assert_eq!(orig_bytes, pdf_original);

    // 2. Document server-side text redaction.
    let (status, txt_red) = send_json(
        &app,
        Method::POST,
        &format!("/api/documents/{txt_doc}/versions/1/redactions/text"),
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "red-txt-1",
            "redactedFields": ["approver_email"],
            "redactTerms": ["secret.person@example.com"],
            "reason": "Mask approver email for external audit",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{txt_red}");
    assert_eq!(
        txt_red["redaction"]["originalDigest"],
        sha256_prefixed_bytes(&txt_original)
    );
    assert_ne!(
        txt_red["redaction"]["redactedDigest"],
        txt_red["redaction"]["originalDigest"]
    );
    let txt_red_id = txt_red["redaction"]["id"].as_str().unwrap().to_owned();
    let (status, _, txt_dl) = raw_request(
        &app,
        Method::GET,
        &format!("/api/documents/{txt_doc}/versions/1/redactions/{txt_red_id}/download"),
        &operator,
        None,
        Vec::new(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let txt_dl_str = String::from_utf8(txt_dl).unwrap();
    assert!(txt_dl_str.contains("[REDACTED]"));
    assert!(!txt_dl_str.contains("secret.person@example.com"));

    // 3. Check receipt redaction: create a partial derivative masking only `repository` first
    //    (leaving unmasked author email in `redacted_payload` before retention), then the full
    //    redaction masking `observations.detail` and `repository` (selected as latest by eng B).
    let (status, partial_chk_red) = send_json(
        &app,
        Method::POST,
        &format!("/api/checks/chk-red/revisions/{chk_digest}/redactions"),
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "red-chk-partial",
            "redactedFields": ["repository"],
            "reason": "Mask repository name only",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{partial_chk_red}");
    let partial_red_id: i64 = partial_chk_red["redaction"]["id"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();
    let pre_partial_payload: Value = sqlx::query_scalar(
        "SELECT redacted_payload FROM evidence_redactions
         WHERE workspace_id = $1 AND id = $2",
    )
    .bind(&workspace)
    .bind(partial_red_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(
        pre_partial_payload
            .to_string()
            .contains("secret.author@example.com"),
        "partial derivative retains unmasked observation detail prior to tombstoning"
    );

    let (status, chk_red) = send_json(
        &app,
        Method::POST,
        &format!("/api/checks/chk-red/revisions/{chk_digest}/redactions"),
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "red-chk-1",
            "redactedFields": ["observations.detail", "repository"],
            "reason": "Mask author email and repository name",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{chk_red}");
    assert_eq!(chk_red["redaction"]["originalDigest"], chk_digest);
    assert_ne!(chk_red["redaction"]["redactedDigest"], chk_digest);

    // Original check revision receipt remains completely untouched!
    let (status, orig_rev) = send_json(
        &app,
        Method::GET,
        "/api/checks/chk-red/review",
        &operator,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{orig_rev}");
    assert_eq!(orig_rev["evidenceRevisionDigest"], chk_digest);
    assert!(
        orig_rev.to_string().contains("secret.author@example.com"),
        "original check receipt must stay untouched"
    );

    // 4. Create engagement A (unrestricted) and engagement B (restricted to redacted derivatives).
    let (status, eng_a) = send_json(
        &app,
        Method::POST,
        "/api/audit-engagements",
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "eng-unredacted",
            "title": "Unredacted Engagement",
            "periodFrom": "2026-01-01",
            "periodUntil": "2026-01-31",
            "accessStartsOn": "2026-01-01",
            "accessEndsOn": "2999-12-31",
            "reviewerMemberId": "auditor",
            "selections": [
                { "kind": "check", "checkId": "chk-red", "evidenceRevisionDigest": chk_digest }
            ],
            "documentVersionSelections": [
                { "controlId": control_id, "pinId": pdf_pin }
            ],
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{eng_a}");
    let eng_a_id = eng_a["id"].as_str().unwrap().to_owned();
    release_engagement(&app, &workspace, "operator", &operator, &eng_a_id).await;

    let (status, eng_b) = send_json(
        &app,
        Method::POST,
        "/api/audit-engagements",
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "eng-redacted",
            "title": "Redacted Engagement",
            "periodFrom": "2026-01-01",
            "periodUntil": "2026-01-31",
            "accessStartsOn": "2026-01-01",
            "accessEndsOn": "2999-12-31",
            "reviewerMemberId": "auditor",
            "restrictedExportClasses": ["document_versions", "check_receipts"],
            "selections": [
                { "kind": "check", "checkId": "chk-red", "evidenceRevisionDigest": chk_digest }
            ],
            "documentVersionSelections": [
                { "controlId": control_id, "pinId": pdf_pin },
                { "controlId": control_id, "pinId": txt_pin }
            ],
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{eng_b}");
    let eng_b_id = eng_b["id"].as_str().unwrap().to_owned();
    release_engagement(&app, &workspace, "operator", &operator, &eng_b_id).await;

    // Reviewer view of engagement B marks both documents and check redacted with digests & fields.
    let (status, reviewer_eng_b) = send_json(
        &app,
        Method::GET,
        &format!("/api/audit-engagements/{eng_b_id}"),
        &auditor,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{reviewer_eng_b}");
    assert_eq!(reviewer_eng_b["selections"][0]["redacted"], true);
    assert_eq!(
        reviewer_eng_b["selections"][0]["originalDigest"],
        chk_digest
    );
    assert_eq!(
        reviewer_eng_b["selections"][0]["redaction"]["redactedDigest"],
        chk_red["redaction"]["redactedDigest"]
    );
    for doc_sel in reviewer_eng_b["documentVersions"].as_array().unwrap() {
        assert_eq!(doc_sel["redacted"], true, "{doc_sel}");
        assert!(doc_sel["originalDigest"].is_string());
        assert!(
            !doc_sel["redaction"]["redactedFields"]
                .as_array()
                .unwrap()
                .is_empty()
        );
    }

    // Export both signed handoff ZIPs.
    let (status, zip_unredacted) = send_bytes(
        &app,
        Method::POST,
        &format!("/api/audit-engagements/{eng_a_id}/export"),
        &auditor,
        Some(json!({ "workspaceId": workspace, "memberId": "auditor" })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let (status, zip_redacted) = send_bytes(
        &app,
        Method::POST,
        &format!("/api/audit-engagements/{eng_b_id}/export"),
        &auditor,
        Some(json!({ "workspaceId": workspace, "memberId": "auditor" })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let redacted_handoff = read_zip_json(&zip_redacted, "handoff.json");
    assert_eq!(redacted_handoff["redactions"].as_array().unwrap().len(), 3);
    assert!(
        !redacted_handoff
            .to_string()
            .contains("secret.author@example.com"),
        "redacted handoff must not contain masked check author email"
    );
    assert!(
        !redacted_handoff
            .to_string()
            .contains("secret.person@example.com"),
        "redacted handoff must not contain masked document email"
    );

    // 5. Complete both engagements, configure 1-day retention, and delete originals!
    complete_engagement(&app, &workspace, "operator", &operator, &eng_a_id).await;
    complete_engagement(&app, &workspace, "operator", &operator, &eng_b_id).await;
    for class in ["uploaded_documents", "connector_receipts"] {
        let (status, _) = send_json(
            &app,
            Method::PUT,
            &format!("/api/retention/rules/{class}"),
            &operator,
            Some(json!({ "workspaceId": workspace, "memberId": "operator", "retentionDays": 1 })),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
    }
    sqlx::query(
        "UPDATE evidence_document_versions
         SET uploaded_at = '2025-01-01T00:00:00Z', retention_due_at = '2025-01-02T00:00:00Z'
         WHERE workspace_id = $1",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "UPDATE checks SET retention_due_at = '2025-01-02T00:00:00Z'
         WHERE workspace_id = $1 AND id <> 'chk-w2-8-anchor'",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "UPDATE checks SET retention_due_at = NULL
         WHERE workspace_id = $1 AND id = 'chk-w2-8-anchor'",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();

    // Retention deletes the unlinked check (engagements are completed!) while respecting current
    // revision-1 control pins on pdf_doc and txt_doc.
    let (status, run_resp) = send_json(
        &app,
        Method::POST,
        "/api/retention/run",
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "ac4-run-1",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{run_resp}");
    assert_eq!(run_resp["deletedCount"], 1, "{run_resp}");
    assert_eq!(run_resp["heldCount"], 2, "{run_resp}");

    // Revise control_id to revision 2 so the rev-1 pins are superseded. Because both engagements
    // are completed (packages keep their own bytes), the REAL POST /api/retention/run job now
    // tombstones both exported document versions and unlinks their blobs from EvidenceStore!
    revise_control(
        &app,
        &workspace,
        "operator",
        &operator,
        &control_id,
        1,
        "ac4-ctrl-rev2",
        "CC7.1",
    )
    .await;
    let (status, run_docs) = send_json(
        &app,
        Method::POST,
        "/api/retention/run",
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "ac4-run-2",
            "evidenceClass": "uploaded_documents",
            "reason": "Post-handoff real retention job run",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{run_docs}");
    assert_eq!(run_docs["deletedCount"], 2, "{run_docs}");
    assert_eq!(run_docs["heldCount"], 0, "{run_docs}");

    // Confirm original blobs are truly deleted from EvidenceStore.
    assert!(store.read(&sha256_hex_bytes(&pdf_original)).await.is_err());
    assert!(store.read(&sha256_hex_bytes(&txt_original)).await.is_err());

    // Confirm tombstoned check redactions scrub `redacted_payload` (including the partial
    // derivative that originally retained `secret.author@example.com`) while keeping digest links.
    type CheckRedactionRow = (Option<DateTime<Utc>>, String, String, Option<Value>);
    let chk_red_rows: Vec<CheckRedactionRow> = sqlx::query_as(
        "SELECT tombstoned_at, original_digest, redacted_digest, redacted_payload
         FROM evidence_redactions
         WHERE workspace_id = $1 AND target_kind = 'check_receipt' AND check_id = 'chk-red'
         ORDER BY id ASC",
    )
    .bind(&workspace)
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(chk_red_rows.len(), 2);
    for (tombstoned_at, orig_digest, red_digest, payload) in &chk_red_rows {
        assert!(
            tombstoned_at.is_some(),
            "check redaction must be tombstoned"
        );
        let payload = payload
            .as_ref()
            .expect("tombstoned check redaction keeps object marker");
        assert_eq!(
            *payload,
            json!({
                "tombstoned": true,
                "originalDigest": orig_digest,
                "redactedDigest": red_digest,
            })
        );
        assert!(
            !payload.to_string().contains("secret.author@example.com"),
            "tombstoned check redaction payload must not retain personal fields: {payload}"
        );
    }

    // Confirm tombstoned document redactions scrub `redacted_file_name` to `[deleted]`.
    let doc_red_rows: Vec<(Option<DateTime<Utc>>, Option<String>)> = sqlx::query_as(
        "SELECT tombstoned_at, redacted_file_name
         FROM evidence_redactions
         WHERE workspace_id = $1 AND target_kind = 'document_version'
         ORDER BY id ASC",
    )
    .bind(&workspace)
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(doc_red_rows.len(), 2);
    for (tombstoned_at, redacted_file_name) in &doc_red_rows {
        assert!(
            tombstoned_at.is_some(),
            "document redaction must be tombstoned"
        );
        assert_eq!(redacted_file_name.as_deref(), Some("[deleted]"));
    }

    // 6. AC 4: Offline verify-handoff STILL passes on BOTH unredacted AND redacted ZIPs!
    let report_a = handoff_package::verify::verify(&mut Cursor::new(&zip_unredacted), None);
    assert!(
        report_a.passed(),
        "unredacted handoff must still verify offline after original deletion: {:?}",
        report_a.problems
    );

    let report_b = handoff_package::verify::verify(&mut Cursor::new(&zip_redacted), None);
    assert!(
        report_b.passed(),
        "redacted handoff must still verify offline after original deletion: {:?}",
        report_b.problems
    );
    assert!(
        report_b
            .verified
            .iter()
            .any(|line| line.contains("redacted derivative") && line.contains("original digest")),
        "expected redaction verification line in report: {:?}",
        report_b.verified
    );

    // 7. Tamper break-check: altering handoff.json fails offline verification.
    let tampered = tamper_zip_entry(&zip_redacted, "handoff.json", br#"{"tampered":true}"#);
    let report_tampered = handoff_package::verify::verify(&mut Cursor::new(&tampered), None);
    assert!(
        !report_tampered.passed(),
        "tampered handoff package must fail offline verification"
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn ac5_restricted_export_enforces_fail_closed_across_all_reviewer_and_bypass_routes() {
    let _job_guard = JOB_RUN_ONCE_GUARD.read().await;
    let pool = test_pool().await;
    let (_dir, _store, app) = build_signed_app(pool.clone());
    let workspace = access::random_token().unwrap();
    let operator = sign_in_as(&pool, &app, &workspace, "operator", Role::Operator, &[]).await;
    let auditor = sign_in_as(&pool, &app, &workspace, "auditor", Role::Reviewer, &[]).await;

    let control_id =
        create_control(&app, &workspace, "operator", &operator, "ctrl-r5", "CC6.1").await;
    let doc_id = upload_document(
        &app,
        &workspace,
        "operator",
        &operator,
        "doc-r5",
        "RestrictedDoc",
        "restricted.pdf",
        "application/pdf",
        PDF_ORIGINAL,
    )
    .await;
    let pin_id = pin_document(
        &app,
        &workspace,
        "operator",
        &operator,
        &control_id,
        &doc_id,
        1,
        "pin-r5",
    )
    .await;
    insert_check_with_observation(
        &pool,
        &workspace,
        "chk-r5",
        "2026-01-12T00:00:00Z",
        "unredacted.email@example.com",
    )
    .await;
    let chk_digest = fetch_check_revision_digest(&app, &operator, "chk-r5").await;

    // Create engagement with restrictedExportClasses enabled BEFORE any redactions exist.
    let (status, eng) = send_json(
        &app,
        Method::POST,
        "/api/audit-engagements",
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "eng-r5",
            "title": "Restricted Audit",
            "periodFrom": "2026-01-01",
            "periodUntil": "2026-01-31",
            "accessStartsOn": "2026-01-01",
            "accessEndsOn": "2999-12-31",
            "reviewerMemberId": "auditor",
            "restrictedExportClasses": ["document_versions", "check_receipts"],
            "selections": [
                { "kind": "check", "checkId": "chk-r5", "evidenceRevisionDigest": chk_digest }
            ],
            "documentVersionSelections": [
                { "controlId": control_id, "pinId": pin_id }
            ],
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{eng}");
    let eng_id = eng["id"].as_str().unwrap().to_owned();
    release_engagement(&app, &workspace, "operator", &operator, &eng_id).await;

    // 1. Export before redaction -> 409 redacted_derivative_required.
    let (status, exp_err) = send_json(
        &app,
        Method::POST,
        &format!("/api/audit-engagements/{eng_id}/export"),
        &operator,
        Some(json!({ "workspaceId": workspace, "memberId": "operator" })),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{exp_err}");
    assert_eq!(exp_err["error"], "redacted_derivative_required");

    // 2. Reviewer download & check read before redaction -> 403 unredacted_export_restricted
    //    AND denial MUST be persisted in access_events!
    let (status, dl_err) = send_json(
        &app,
        Method::GET,
        &format!("/api/audit-engagements/{eng_id}/documents/{doc_id}/versions/1/download"),
        &auditor,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{dl_err}");
    assert_eq!(dl_err["error"], "unredacted_export_restricted");

    let (status, chk_err) = send_json(
        &app,
        Method::GET,
        &format!("/api/audit-engagements/{eng_id}/checks/chk-r5/revisions/{chk_digest}"),
        &auditor,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{chk_err}");
    assert_eq!(chk_err["error"], "unredacted_export_restricted");

    let denied_before: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM access_events
         WHERE workspace_id = $1 AND kind = 'audit_record_access_denied' AND member_id = 'auditor'",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(
        denied_before, 2,
        "denials must be committed to access_events"
    );

    // 3. Create redacted derivatives for both document and check.
    let file_red_uri = format!(
        "/api/documents/{doc_id}/versions/1/redactions?workspaceId={workspace}&memberId=operator\
         &requestId=r5-doc-red&fileName=restricted-redacted.pdf&sha256={}\
         &redactedFields=personal_email&reason=Prepare%20redacted%20copy",
        sha256_prefixed_bytes(PDF_REDACTED)
    );
    let (status, _, _) = raw_request(
        &app,
        Method::POST,
        &file_red_uri,
        &operator,
        Some("application/pdf"),
        PDF_REDACTED.to_vec(),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);

    let (status, chk_red) = send_json(
        &app,
        Method::POST,
        &format!("/api/checks/chk-r5/revisions/{chk_digest}/redactions"),
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "r5-chk-red",
            "redactedFields": ["observations.detail"],
            "reason": "Mask observation detail",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{chk_red}");

    // 4. Reviewer now receives ONLY redacted derivatives on engagement routes.
    let (status, headers, bytes) = raw_request(
        &app,
        Method::GET,
        &format!("/api/audit-engagements/{eng_id}/documents/{doc_id}/versions/1/download"),
        &auditor,
        None,
        Vec::new(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(bytes, PDF_REDACTED);
    assert_eq!(headers["x-content-redacted"], "true");

    let (status, chk_view) = send_json(
        &app,
        Method::GET,
        &format!("/api/audit-engagements/{eng_id}/checks/chk-r5/revisions/{chk_digest}"),
        &auditor,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{chk_view}");
    assert_eq!(chk_view["redacted"], true);
    assert!(
        !chk_view
            .to_string()
            .contains("unredacted.email@example.com")
    );
    assert_eq!(
        chk_view["evidenceRevisionDigest"],
        chk_red["redaction"]["redactedDigest"]
    );

    // 5. EVERY bypass route & `?variant=original` MUST return 403 for Reviewer!
    let (status, orig_doc_err) = send_json(
        &app,
        Method::GET,
        &format!(
            "/api/audit-engagements/{eng_id}/documents/{doc_id}/versions/1/download?variant=original"
        ),
        &auditor,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{orig_doc_err}");
    assert_eq!(orig_doc_err["error"], "unredacted_export_restricted");

    let (status, orig_chk_err) = send_json(
        &app,
        Method::GET,
        &format!(
            "/api/audit-engagements/{eng_id}/checks/chk-r5/revisions/{chk_digest}?variant=original"
        ),
        &auditor,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{orig_chk_err}");
    assert_eq!(orig_chk_err["error"], "unredacted_export_restricted");

    // Direct document download (OWN_CONTROLS only) -> 403.
    let (status, direct_doc_err) = send_json(
        &app,
        Method::GET,
        &format!("/api/documents/{doc_id}/versions/1/download"),
        &auditor,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{direct_doc_err}");

    // All 6 direct check read / review / export routes -> 403 unredacted_export_restricted!
    for (method, path, body) in [
        (Method::GET, "/api/checks/chk-r5".to_owned(), None),
        (
            Method::POST,
            "/api/checks/chk-r5/export".to_owned(),
            Some(json!({ "workspaceId": workspace, "memberId": "auditor" })),
        ),
        (
            Method::POST,
            "/api/checks/chk-r5/bundle".to_owned(),
            Some(json!({ "workspaceId": workspace, "memberId": "auditor" })),
        ),
        (
            Method::POST,
            "/api/checks/chk-r5/connector-record".to_owned(),
            Some(json!({ "workspaceId": workspace, "memberId": "auditor" })),
        ),
        (Method::GET, "/api/checks/chk-r5/review".to_owned(), None),
        (
            Method::GET,
            format!("/api/checks/chk-r5/review/revisions/{chk_digest}"),
            None,
        ),
        (
            Method::POST,
            "/api/checks/chk-r5/review/disposition".to_owned(),
            Some(json!({
                "workspaceId": workspace,
                "memberId": "auditor",
                "requestId": "ac5-disp-bypass",
                "evidenceRevisionDigest": chk_digest,
                "disposition": "accepted",
                "rationale": "Should be denied on restricted check",
            })),
        ),
        (
            Method::POST,
            "/api/checks/chk-r5/review/follow-ups".to_owned(),
            Some(json!({
                "workspaceId": workspace,
                "memberId": "auditor",
                "requestId": "ac5-fu-bypass",
                "evidenceRevisionDigest": chk_digest,
                "prompt": "Should be denied on restricted check",
            })),
        ),
        (
            Method::POST,
            "/api/checks/chk-r5/review/follow-ups/1/resolve".to_owned(),
            Some(json!({
                "workspaceId": workspace,
                "memberId": "auditor",
                "requestId": "ac5-resolve-bypass",
                "evidenceRevisionDigest": chk_digest,
                "resolutionNote": "Should be denied on restricted check",
            })),
        ),
    ] {
        let (status, err) = send_json(&app, method.clone(), &path, &auditor, body).await;
        assert_eq!(
            status,
            StatusCode::FORBIDDEN,
            "bypass route {method} {path} must return 403 for reviewer: {err}"
        );
        assert_eq!(
            err["error"], "unredacted_export_restricted",
            "bypass route {method} {path}: {err}"
        );
    }

    // 6. Export now succeeds and embeds ONLY redacted derivatives.
    let (status, zip_bytes) = send_bytes(
        &app,
        Method::POST,
        &format!("/api/audit-engagements/{eng_id}/export"),
        &auditor,
        Some(json!({ "workspaceId": workspace, "memberId": "auditor" })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let handoff = read_zip_json(&zip_bytes, "handoff.json");
    assert!(!handoff.to_string().contains("unredacted.email@example.com"));
    assert_eq!(handoff["redactions"].as_array().unwrap().len(), 2);

    // 7. PUT /api/audit-engagements/{id}/export-restrictions works while open, 409 once completed.
    let (status, updated) = send_json(
        &app,
        Method::PUT,
        &format!("/api/audit-engagements/{eng_id}/export-restrictions"),
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "restrictedExportClasses": ["document_versions"],
            "reason": "Relax check restriction after counsel approval",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{updated}");
    assert_eq!(
        updated["restrictedExportClasses"],
        json!(["document_versions"])
    );

    complete_engagement(&app, &workspace, "operator", &operator, &eng_id).await;
    let (status, closed_err) = send_json(
        &app,
        Method::PUT,
        &format!("/api/audit-engagements/{eng_id}/export-restrictions"),
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "restrictedExportClasses": [],
            "reason": "Attempt change after completion",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{closed_err}");
    assert_eq!(closed_err["error"], "engagement_closed");
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn ac6_legal_hold_capability_separation_of_duties_and_retention_override() {
    let _job_guard = JOB_RUN_ONCE_GUARD.read().await;
    let pool = test_pool().await;
    let (_dir, store, app) = build_signed_app(pool.clone());
    let workspace = access::random_token().unwrap();

    let admin = sign_in_as(
        &pool,
        &app,
        &workspace,
        "admin-only",
        Role::Operator,
        &[Preset::Administrator],
    )
    .await;
    let manager = sign_in_as(
        &pool,
        &app,
        &workspace,
        "manager-only",
        Role::Operator,
        &[Preset::ComplianceManager],
    )
    .await;
    let owner = sign_in_as(
        &pool,
        &app,
        &workspace,
        "owner-only",
        Role::Operator,
        &[Preset::ControlOwner],
    )
    .await;
    let contributor = sign_in_as(
        &pool,
        &app,
        &workspace,
        "contrib-only",
        Role::Operator,
        &[Preset::Contributor],
    )
    .await;
    let reviewer = sign_in_as(&pool, &app, &workspace, "reviewer", Role::Reviewer, &[]).await;
    let tester = sign_in_as(&pool, &app, &workspace, "tester", Role::Tester, &[]).await;
    let participant = sign_in_as(
        &pool,
        &app,
        &workspace,
        "participant",
        Role::Participant,
        &[],
    )
    .await;

    // ComplianceManager uploads a document and configures 1-day retention.
    let doc_bytes = format!("%PDF-1.7 legal hold override test bytes {workspace}").into_bytes();
    let doc_id = upload_document(
        &app,
        &workspace,
        "manager-only",
        &manager,
        "doc-lh",
        "HoldSubject",
        "hold-subject.pdf",
        "application/pdf",
        &doc_bytes,
    )
    .await;
    let (status, _) = send_json(
        &app,
        Method::PUT,
        "/api/retention/rules/uploaded_documents",
        &manager,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "manager-only",
            "retentionDays": 1,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    sqlx::query(
        "UPDATE evidence_document_versions
         SET uploaded_at = '2025-01-01T00:00:00Z', retention_due_at = '2025-01-02T00:00:00Z'
         WHERE workspace_id = $1 AND document_id = $2",
    )
    .bind(&workspace)
    .bind(doc_id.parse::<i64>().unwrap())
    .execute(&pool)
    .await
    .unwrap();

    // 1. ALL 6 non-LEGAL_HOLD roles/presets get 403 role_not_allowed on place_hold!
    for (label, member_id, cookie) in [
        ("ComplianceManager", "manager-only", &manager),
        ("ControlOwner", "owner-only", &owner),
        ("Contributor", "contrib-only", &contributor),
        ("Reviewer", "reviewer", &reviewer),
        ("Tester", "tester", &tester),
        ("Participant", "participant", &participant),
    ] {
        let (status, body) = send_json(
            &app,
            Method::POST,
            "/api/retention/legal-holds",
            cookie,
            Some(json!({
                "workspaceId": workspace,
                "memberId": member_id,
                "requestId": format!("denied-{member_id}"),
                "evidenceClass": "uploaded_documents",
                "recordId": format!("{doc_id}:v1"),
                "title": "Unauthorized hold",
                "reason": "Must be rejected by route_guard",
            })),
        )
        .await;
        assert_eq!(
            status,
            StatusCode::FORBIDDEN,
            "{label} must be refused place_hold: {body}"
        );
        assert_eq!(body["error"], "role_not_allowed", "{label}: {body}");
    }

    // 2. Administrator (has legal_hold:workspace) places the hold -> 201 Created.
    let (status, placed) = send_json(
        &app,
        Method::POST,
        "/api/retention/legal-holds",
        &admin,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "admin-only",
            "requestId": "hold-ac6-1",
            "evidenceClass": "uploaded_documents",
            "recordId": format!("{doc_id}:v1"),
            "title": "Regulatory Inquiry 2026-99",
            "reason": "Preserve evidence for external regulator",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{placed}");
    let hold_id = placed["hold"]["id"].as_str().unwrap().to_owned();

    // 3. ALL 6 non-LEGAL_HOLD roles/presets get 403 role_not_allowed on release_hold!
    for (label, member_id, cookie) in [
        ("ComplianceManager", "manager-only", &manager),
        ("ControlOwner", "owner-only", &owner),
        ("Contributor", "contrib-only", &contributor),
        ("Reviewer", "reviewer", &reviewer),
        ("Tester", "tester", &tester),
        ("Participant", "participant", &participant),
    ] {
        let (status, body) = send_json(
            &app,
            Method::POST,
            &format!("/api/retention/legal-holds/{hold_id}/release"),
            cookie,
            Some(json!({
                "workspaceId": workspace,
                "memberId": member_id,
                "requestId": format!("ac6-unauth-{label}"),
                "reason": "Unauthorized release",
            })),
        )
        .await;
        assert_eq!(
            status,
            StatusCode::FORBIDDEN,
            "{label} must be refused release_hold: {body}"
        );
        assert_eq!(body["error"], "role_not_allowed", "{label}: {body}");
    }

    // 4. ComplianceManager runs retention -> hold overrides retention and skips deletion!
    let (status, run_held) = send_json(
        &app,
        Method::POST,
        "/api/retention/run",
        &manager,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "manager-only",
            "requestId": "ac6-run-held",
            "evidenceClass": "uploaded_documents",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{run_held}");
    assert_eq!(run_held["deletedCount"], 0);
    assert_eq!(run_held["heldCount"], 1);
    assert!(store.read(&sha256_hex_bytes(&doc_bytes)).await.is_ok());

    // DELETE /api/documents/{id}/versions/1 names the legal_hold in holders.
    let (status, del_refused) = send_json(
        &app,
        Method::DELETE,
        &format!("/api/documents/{doc_id}/versions/1"),
        &manager,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{del_refused}");
    assert_eq!(del_refused["error"], "document_version_held");
    assert!(
        del_refused["holders"]
            .as_array()
            .unwrap()
            .iter()
            .any(|h| h["kind"] == "legal_hold"),
        "expected legal_hold in VersionKept.holders: {del_refused}"
    );

    // 5. Administrator releases the hold with reason -> 200 OK (second release -> 409).
    let (status, released) = send_json(
        &app,
        Method::POST,
        &format!("/api/retention/legal-holds/{hold_id}/release"),
        &admin,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "admin-only",
            "requestId": "ac6-release-1",
            "reason": "Regulatory inquiry formally closed",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{released}");
    assert_eq!(
        released["hold"]["releaseReason"],
        "Regulatory inquiry formally closed"
    );

    let (status, re_release) = send_json(
        &app,
        Method::POST,
        &format!("/api/retention/legal-holds/{hold_id}/release"),
        &admin,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "admin-only",
            "requestId": "ac6-release-2",
            "reason": "Second release",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{re_release}");
    assert_eq!(re_release["error"], "legal_hold_already_released");

    // 6. Next retention run deletes the unblocked record to a digest tombstone!
    let (status, run_deleted) = send_json(
        &app,
        Method::POST,
        "/api/retention/run",
        &manager,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "manager-only",
            "requestId": "ac6-run-delete",
            "evidenceClass": "uploaded_documents",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{run_deleted}");
    assert_eq!(run_deleted["deletedCount"], 1);
    assert_eq!(
        run_deleted["tombstones"][0]["originalDigest"],
        sha256_prefixed_bytes(&doc_bytes)
    );
    assert!(store.read(&sha256_hex_bytes(&doc_bytes)).await.is_err());
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn ac7_per_record_auditor_withdrawal_blocks_reviewer_and_preserves_handoff_history() {
    let _job_guard = JOB_RUN_ONCE_GUARD.read().await;
    let pool = test_pool().await;
    let (_dir, _store, app) = build_signed_app(pool.clone());
    let workspace = access::random_token().unwrap();
    let operator = sign_in_as(&pool, &app, &workspace, "operator", Role::Operator, &[]).await;
    let auditor = sign_in_as(&pool, &app, &workspace, "auditor", Role::Reviewer, &[]).await;
    let tester = sign_in_as(&pool, &app, &workspace, "tester", Role::Tester, &[]).await;

    // Prepare document, check, and external finding report with stored report file.
    let control_id =
        create_control(&app, &workspace, "operator", &operator, "ctrl-w7", "CC8.1").await;
    let doc_id = upload_document(
        &app,
        &workspace,
        "operator",
        &operator,
        "doc-w7",
        "WithdrawnDoc",
        "withdrawn.pdf",
        "application/pdf",
        PDF_ORIGINAL,
    )
    .await;
    let pin_id = pin_document(
        &app,
        &workspace,
        "operator",
        &operator,
        &control_id,
        &doc_id,
        1,
        "pin-w7",
    )
    .await;

    insert_check_with_observation(
        &pool,
        &workspace,
        "chk-w7",
        "2026-01-12T00:00:00Z",
        "check to withdraw",
    )
    .await;
    let chk_digest = fetch_check_revision_digest(&app, &operator, "chk-w7").await;

    let (status, finding_resp) = send_json(
        &app,
        Method::POST,
        "/api/external-findings",
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "find-w7",
            "title": "Q1 Pen Test",
            "scope": "API gateway",
            "testerMemberId": "tester",
            "remediationOwnerMemberId": "operator",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{finding_resp}");
    let finding_id = finding_resp["id"].as_str().unwrap().to_owned();

    let report_file_uri = format!(
        "/api/external-findings/{finding_id}/report-files?workspaceId={workspace}&memberId=tester\
         &requestId=rf-w7&fileName=pentest.pdf"
    );
    let (status, _, rf_body) = raw_request(
        &app,
        Method::POST,
        &report_file_uri,
        &tester,
        Some("application/pdf"),
        PDF_REPORT.to_vec(),
    )
    .await;
    let rf_json: Value = serde_json::from_slice(&rf_body).unwrap();
    assert_eq!(status, StatusCode::CREATED, "{rf_json}");
    let report_file_id = rf_json["id"].as_str().unwrap().to_owned();

    let (status, report_resp) = send_json(
        &app,
        Method::POST,
        &format!("/api/external-findings/{finding_id}/reports"),
        &tester,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "tester",
            "requestId": "rep-w7",
            "assessedOn": "2026-01-12",
            "reportFileId": report_file_id,
            "summary": "Initial assessment report",
            "outcome": "finding_confirmed",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{report_resp}");
    let report_id = report_resp["id"].as_str().unwrap().to_owned();

    // Create & release engagement with all 3 records, then export 1 immutable handoff history entry.
    let (status, eng) = send_json(
        &app,
        Method::POST,
        "/api/audit-engagements",
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "eng-w7",
            "title": "Withdrawal Engagement",
            "periodFrom": "2026-01-01",
            "periodUntil": "2026-01-31",
            "accessStartsOn": "2026-01-01",
            "accessEndsOn": "2999-12-31",
            "reviewerMemberId": "auditor",
            "selections": [
                { "kind": "check", "checkId": "chk-w7", "evidenceRevisionDigest": chk_digest },
                { "kind": "report", "findingId": finding_id, "reportId": report_id }
            ],
            "documentVersionSelections": [
                { "controlId": control_id, "pinId": pin_id }
            ],
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{eng}");
    let eng_id = eng["id"].as_str().unwrap().to_owned();
    release_engagement(&app, &workspace, "operator", &operator, &eng_id).await;

    let (status, _) = send_bytes(
        &app,
        Method::POST,
        &format!("/api/audit-engagements/{eng_id}/export"),
        &auditor,
        Some(json!({ "workspaceId": workspace, "memberId": "auditor" })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, exports_before) = send_json(
        &app,
        Method::GET,
        &format!("/api/audit-engagements/{eng_id}/exports"),
        &operator,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{exports_before}");
    assert_eq!(exports_before["exports"].as_array().unwrap().len(), 1);

    // Withdraw all 3 records with explicit reasons (and verify idempotency on repeat!).
    let (status, w_doc) = send_json(
        &app,
        Method::POST,
        &format!("/api/audit-engagements/{eng_id}/documents/{doc_id}/versions/1/withdraw"),
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "reason": "Document shared out of scope",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{w_doc}");
    assert_eq!(
        w_doc["selection"]["withdrawnReason"],
        "Document shared out of scope"
    );
    // Repeat withdrawal stays idempotent and keeps original reason!
    let (status, w_doc_2) = send_json(
        &app,
        Method::POST,
        &format!("/api/audit-engagements/{eng_id}/documents/{doc_id}/versions/1/withdraw"),
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "reason": "Different second reason must not overwrite",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{w_doc_2}");
    assert_eq!(
        w_doc_2["selection"]["withdrawnReason"],
        "Document shared out of scope"
    );

    let (status, w_chk) = send_json(
        &app,
        Method::POST,
        &format!("/api/audit-engagements/{eng_id}/checks/chk-w7/revisions/{chk_digest}/withdraw"),
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "ac7-withdraw-chk",
            "reason": "Check contained customer data",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{w_chk}");
    assert_eq!(w_chk["withdrawnReason"], "Check contained customer data");

    let rep_wd_path = format!(
        "/api/audit-engagements/{eng_id}/findings/{finding_id}/reports/{report_id}/withdraw"
    );
    let rep_wd_body = json!({
        "workspaceId": workspace,
        "memberId": "operator",
        "requestId": "ac7-withdraw-rep",
        "reason": "Report superseded by redacted edition",
    });
    let (status, w_rep) = send_json(
        &app,
        Method::POST,
        &rep_wd_path,
        &operator,
        Some(rep_wd_body.clone()),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{w_rep}");
    assert_eq!(
        w_rep["withdrawnReason"],
        "Report superseded by redacted edition"
    );
    // Exact replay returns 200; same requestId with modified reason returns 409 request_id_reused;
    // fresh requestId on already-withdrawn report returns state-idempotent 200 keeping original reason.
    let (status, w_rep_replay) = send_json(
        &app,
        Method::POST,
        &rep_wd_path,
        &operator,
        Some(rep_wd_body),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{w_rep_replay}");
    assert_eq!(w_rep_replay["withdrawnAt"], w_rep["withdrawnAt"]);
    let (status, w_rep_mismatch) = send_json(
        &app,
        Method::POST,
        &rep_wd_path,
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "ac7-withdraw-rep",
            "reason": "Mismatched report reason",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{w_rep_mismatch}");
    assert_eq!(w_rep_mismatch["error"], "request_id_reused");
    let (status, w_rep_idemp) = send_json(
        &app,
        Method::POST,
        &rep_wd_path,
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "ac7-withdraw-rep-second",
            "reason": "Second reason must not overwrite",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{w_rep_idemp}");
    assert_eq!(
        w_rep_idemp["withdrawnReason"],
        "Report superseded by redacted edition"
    );

    // Reviewer requests for ALL 3 (including report /file and direct check route) return 403!
    let (status, d_err) = send_json(
        &app,
        Method::GET,
        &format!("/api/audit-engagements/{eng_id}/documents/{doc_id}/versions/1/download"),
        &auditor,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{d_err}");
    assert_eq!(d_err["error"], "document_access_denied");

    for path in [
        format!("/api/audit-engagements/{eng_id}/checks/chk-w7/revisions/{chk_digest}"),
        "/api/checks/chk-w7".to_owned(),
        format!("/api/audit-engagements/{eng_id}/findings/{finding_id}/reports/{report_id}"),
        format!("/api/audit-engagements/{eng_id}/findings/{finding_id}/reports/{report_id}/file"),
    ] {
        let (status, err) = send_json(&app, Method::GET, &path, &auditor, None).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{path}: {err}");
        assert_eq!(err["error"], "audit_record_withdrawn", "{path}: {err}");
    }

    // Engagement detail shows withdrawal actor, time, and reason on all 3 records.
    let (status, eng_detail) = send_json(
        &app,
        Method::GET,
        &format!("/api/audit-engagements/{eng_id}"),
        &operator,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{eng_detail}");
    assert_eq!(
        eng_detail["documentVersions"][0]["withdrawnReason"],
        "Document shared out of scope"
    );
    let selections = eng_detail["selections"].as_array().unwrap();
    assert!(selections.iter().any(|s| {
        s["kind"] == "check"
            && s["withdrawnByMemberId"] == "operator"
            && s["withdrawnReason"] == "Check contained customer data"
    }));
    assert!(selections.iter().any(|s| {
        s["kind"] == "report"
            && s["withdrawnByMemberId"] == "operator"
            && s["withdrawnReason"] == "Report superseded by redacted edition"
    }));

    // Reviewer engagement detail masks withdrawn document metadata (including digest=null) and
    // withdrawn external report title (`356-13`), and strips PersonRef.active.
    let (status, auditor_detail) = send_json(
        &app,
        Method::GET,
        &format!("/api/audit-engagements/{eng_id}"),
        &auditor,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{auditor_detail}");
    let aud_doc = &auditor_detail["documentVersions"][0];
    assert_eq!(aud_doc["documentTitle"], "Withdrawn document");
    assert_eq!(aud_doc["fileName"], "");
    assert_eq!(aud_doc["sizeBytes"], 0);
    assert!(aud_doc["digest"].is_null(), "{aud_doc}");
    assert_eq!(aud_doc["withdrawnBy"]["id"], "operator");
    assert!(aud_doc["withdrawnBy"]["active"].is_null(), "{aud_doc}");
    let aud_selections = auditor_detail["selections"].as_array().unwrap();
    let aud_report = aud_selections
        .iter()
        .find(|s| s["kind"] == "report")
        .unwrap();
    assert_eq!(aud_report["title"], "Withdrawn report", "{aud_report}");
    assert_eq!(aud_report["withdrawnBy"]["id"], "operator");
    assert!(
        aud_report["withdrawnBy"]["active"].is_null(),
        "{aud_report}"
    );

    // Earlier handoff export history is immutable and untouched.
    let (status, exports_after) = send_json(
        &app,
        Method::GET,
        &format!("/api/audit-engagements/{eng_id}/exports"),
        &operator,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(exports_before["exports"], exports_after["exports"]);

    // Activity contains exactly 3 audit_record_withdrawn events (no duplicate on retry!) + denials
    // including the withdrawn document download denial (`reason = "withdrawn"`, `356-38`).
    let activity = list_all_activity(&app, &operator).await;
    let withdrawn_events: Vec<&Value> = activity
        .iter()
        .filter(|e| e["kind"] == "audit_record_withdrawn")
        .collect();
    assert_eq!(withdrawn_events.len(), 3, "{withdrawn_events:?}");
    let denied_events: Vec<&Value> = activity
        .iter()
        .filter(|e| e["kind"] == "audit_record_access_denied")
        .collect();
    assert!(denied_events.len() >= 5, "{denied_events:?}");
    assert!(
        denied_events.iter().any(|e| {
            e["lifecycleEvent"]["targetKind"] == "document_version"
                && e["lifecycleEvent"]["reason"] == "withdrawn"
        }),
        "withdrawn document download must record audit_record_access_denied with reason=withdrawn: {denied_events:?}"
    );

    // Operator deactivation flips withdrawnBy.active to false (`356-41`).
    let second_op = sign_in_as(&pool, &app, &workspace, "op-two", Role::Operator, &[]).await;
    let (status, deact) = send_json(
        &app,
        Method::POST,
        "/api/members/operator/deactivate",
        &second_op,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "op-two",
            "requestId": "ac7-deact-op",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{deact}");
    let (status, post_deact_detail) = send_json(
        &app,
        Method::GET,
        &format!("/api/audit-engagements/{eng_id}"),
        &second_op,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{post_deact_detail}");
    assert_eq!(
        post_deact_detail["documentVersions"][0]["withdrawnBy"]["active"],
        false
    );
    for sel in post_deact_detail["selections"].as_array().unwrap() {
        if sel["withdrawnAt"].is_string() {
            assert_eq!(sel["withdrawnBy"]["active"], false, "{sel}");
        }
    }
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn dsr_erasure_uses_shared_tombstone_path_enforces_legal_basis_and_idempotency() {
    let _job_guard = JOB_RUN_ONCE_GUARD.read().await;
    let pool = test_pool().await;
    let (_dir, store, app) = build_signed_app(pool.clone());
    let workspace = access::random_token().unwrap();
    let operator = sign_in_as(&pool, &app, &workspace, "operator", Role::Operator, &[]).await;

    let control_id = create_control(
        &app, &workspace, "operator", &operator, "ctrl-dsr", "GDPR-17",
    )
    .await;
    let elig_bytes = format!("%PDF-1.7 dsr erasure eligible evidence doc {workspace}").into_bytes();
    let elig_doc = upload_document(
        &app,
        &workspace,
        "operator",
        &operator,
        "dsr-doc-elig",
        "DsrEligible",
        "dsr-elig.pdf",
        "application/pdf",
        &elig_bytes,
    )
    .await;
    let held_bytes = format!("%PDF-1.7 dsr erasure held evidence doc {workspace}").into_bytes();
    let held_doc = upload_document(
        &app,
        &workspace,
        "operator",
        &operator,
        "dsr-doc-held",
        "DsrHeld",
        "dsr-held.pdf",
        "application/pdf",
        &held_bytes,
    )
    .await;
    pin_document(
        &app,
        &workspace,
        "operator",
        &operator,
        &control_id,
        &held_doc,
        1,
        "dsr-pin-held",
    )
    .await;

    // Create an access-only DSR (not erasure) and an open erasure DSR.
    let (status, access_dsr) = send_json(
        &app,
        Method::POST,
        "/api/data-subject-requests",
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "dsr-access-1",
            "receivedOn": "2026-01-10",
            "intakeChannel": "email",
            "processingRole": "controller",
            "requesterType": "customer_user",
            "requestTypes": ["access"],
            "summary": "Access copy request",
            "ownerMemberId": "operator",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{access_dsr}");
    let access_dsr_id = access_dsr["request"]["id"].as_str().unwrap().to_owned();

    let (status, erasure_dsr) = send_json(
        &app,
        Method::POST,
        "/api/data-subject-requests",
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "dsr-erasure-1",
            "receivedOn": "2026-01-10",
            "intakeChannel": "email",
            "processingRole": "controller",
            "requesterType": "customer_user",
            "requestTypes": ["erasure"],
            "summary": "Art. 17 erasure request",
            "ownerMemberId": "operator",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{erasure_dsr}");
    let dsr_id = erasure_dsr["request"]["id"].as_str().unwrap().to_owned();

    // 1. Non-erasure DSR -> 409 dsr_not_erasure.
    let (status, not_erasure) = send_json(
        &app,
        Method::POST,
        &format!("/api/data-subject-requests/{access_dsr_id}/erasure/execute"),
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "exec-non-erasure",
            "targets": [{ "evidenceClass": "uploaded_documents", "recordId": format!("{elig_doc}:v1") }],
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{not_erasure}");
    assert_eq!(not_erasure["error"], "dsr_not_erasure");

    // 2. Executing against eligible + held target WITHOUT legalBasis -> 409 with atomic rollback!
    let (status, missing_basis) = send_json(
        &app,
        Method::POST,
        &format!("/api/data-subject-requests/{dsr_id}/erasure/execute"),
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "exec-missing-basis",
            "targets": [
                { "evidenceClass": "uploaded_documents", "recordId": format!("{elig_doc}:v1") },
                { "evidenceClass": "uploaded_documents", "recordId": format!("{held_doc}:v1") }
            ],
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{missing_basis}");
    assert_eq!(missing_basis["error"], "retention_legal_basis_required");
    assert_eq!(
        missing_basis["blockedItems"][0]["recordId"],
        format!("{held_doc}:v1")
    );
    // Atomic rollback: eligible doc was NOT deleted and blob still exists!
    assert!(store.read(&sha256_hex_bytes(&elig_bytes)).await.is_ok());

    // 3. Retry supplying legalBasis -> 200 OK, eligible tombstoned, held recorded with legalBasis.
    let exec_payload = json!({
        "workspaceId": workspace,
        "memberId": "operator",
        "requestId": "exec-dsr-ok",
        "targets": [
            { "evidenceClass": "uploaded_documents", "recordId": format!("{elig_doc}:v1") },
            { "evidenceClass": "uploaded_documents", "recordId": format!("{held_doc}:v1") }
        ],
        "retainedLegalBases": [
            {
                "evidenceClass": "uploaded_documents",
                "recordId": format!("{held_doc}:v1"),
                "legalBasis": "GDPR Art. 17(3)(b) statutory audit control obligation",
            }
        ],
    });
    let (status, ok_resp) = send_json(
        &app,
        Method::POST,
        &format!("/api/data-subject-requests/{dsr_id}/erasure/execute"),
        &operator,
        Some(exec_payload.clone()),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{ok_resp}");
    assert_eq!(ok_resp["tombstones"].as_array().unwrap().len(), 1);
    assert_eq!(ok_resp["tombstones"][0]["deletionTrigger"], "dsr_erasure");
    assert_eq!(ok_resp["tombstones"][0]["dsrRequestId"], dsr_id);
    assert_eq!(ok_resp["retainedItems"].as_array().unwrap().len(), 1);
    assert_eq!(
        ok_resp["retainedItems"][0]["legalBasis"],
        "GDPR Art. 17(3)(b) statutory audit control obligation"
    );
    assert!(store.read(&sha256_hex_bytes(&elig_bytes)).await.is_err());
    assert!(store.read(&sha256_hex_bytes(&held_bytes)).await.is_ok());

    // 4. Idempotent replay -> 200; conflicting payload with same requestId -> 409 request_id_reused.
    let (status, replay) = send_json(
        &app,
        Method::POST,
        &format!("/api/data-subject-requests/{dsr_id}/erasure/execute"),
        &operator,
        Some(exec_payload),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{replay}");
    assert_eq!(replay["tombstones"], ok_resp["tombstones"]);

    let (status, conflict_replay) = send_json(
        &app,
        Method::POST,
        &format!("/api/data-subject-requests/{dsr_id}/erasure/execute"),
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "exec-dsr-ok",
            "targets": [{ "evidenceClass": "uploaded_documents", "recordId": format!("{held_doc}:v1") }],
            "retainedLegalBases": [{
                "evidenceClass": "uploaded_documents",
                "recordId": format!("{held_doc}:v1"),
                "legalBasis": "Different payload",
            }],
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{conflict_replay}");
    assert_eq!(conflict_replay["error"], "request_id_reused");

    // 5. GET /api/data-subject-requests/{id} exposes erasureTombstones and erasureRetainedItems.
    let (status, detail) = send_json(
        &app,
        Method::GET,
        &format!("/api/data-subject-requests/{dsr_id}"),
        &operator,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{detail}");
    assert_eq!(
        detail["request"]["erasureTombstones"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    assert_eq!(
        detail["request"]["erasureRetainedItems"]
            .as_array()
            .unwrap()
            .len(),
        1
    );

    // 6. Closed DSR rejects erasure execution with 409.
    sqlx::query(
        "UPDATE data_subject_requests
         SET closed_at = statement_timestamp(), closed_by_member_id = 'operator',
             outcome = 'fulfilled', responded_on = '2026-01-12',
             effective_due_on_at_close = initial_due_on
         WHERE workspace_id = $1 AND id = $2",
    )
    .bind(&workspace)
    .bind(dsr_id.parse::<i64>().unwrap())
    .execute(&pool)
    .await
    .unwrap();

    let (status, closed_err) = send_json(
        &app,
        Method::POST,
        &format!("/api/data-subject-requests/{dsr_id}/erasure/execute"),
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "exec-after-close",
            "targets": [{ "evidenceClass": "uploaded_documents", "recordId": format!("{held_doc}:v1") }],
            "retainedLegalBases": [{
                "evidenceClass": "uploaded_documents",
                "recordId": format!("{held_doc}:v1"),
                "legalBasis": "Legal obligation",
            }],
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{closed_err}");
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn dsr_erasure_retains_active_member_without_profile_row_with_legal_basis() {
    let _job_guard = JOB_RUN_ONCE_GUARD.read().await;
    let pool = test_pool().await;
    let (_dir, _store, app) = build_signed_app(pool.clone());
    let workspace = access::random_token().unwrap();
    let operator = sign_in_as(&pool, &app, &workspace, "operator", Role::Operator, &[]).await;

    // Create an active workspace member via CLI access-code issuance (inserts into
    // `workspace_members` without creating a `workspace_member_profiles` row).
    crate::members::codes::issue_code(&pool, &workspace, "cli-active-member", Role::Operator, None)
        .await
        .unwrap();
    let has_profile: bool = sqlx::query_scalar(
        "SELECT EXISTS (
             SELECT 1 FROM workspace_member_profiles
             WHERE workspace_id = $1 AND member_id = 'cli-active-member'
         )",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(
        !has_profile,
        "CLI-created active member must have no workspace_member_profiles row"
    );

    // Retention status recognizes the active member and reports the `active_member` blocker.
    let (status, rec_status) = send_json(
        &app,
        Method::GET,
        "/api/retention/records/people_records/member:cli-active-member/status",
        &operator,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{rec_status}");
    assert!(
        rec_status["blockers"]
            .as_array()
            .unwrap()
            .iter()
            .any(|b| b["kind"] == "active_member"),
        "expected active_member blocker: {rec_status}"
    );

    let (status, dsr_resp) = send_json(
        &app,
        Method::POST,
        "/api/data-subject-requests",
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "dsr-active-member-1",
            "receivedOn": "2026-01-10",
            "intakeChannel": "email",
            "processingRole": "controller",
            "requesterType": "employee",
            "requestTypes": ["erasure"],
            "summary": "Erasure request targeting an active workspace member without a profile row",
            "ownerMemberId": "operator",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{dsr_resp}");
    let dsr_id = dsr_resp["request"]["id"].as_str().unwrap().to_owned();

    // 1. Without `retainedLegalBases`, returns 409 retention_legal_basis_required.
    let (status, missing_basis) = send_json(
        &app,
        Method::POST,
        &format!("/api/data-subject-requests/{dsr_id}/erasure/execute"),
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "exec-cli-member-missing-basis",
            "targets": [
                { "evidenceClass": "people_records", "recordId": "member:cli-active-member" }
            ],
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{missing_basis}");
    assert_eq!(missing_basis["error"], "retention_legal_basis_required");
    assert_eq!(
        missing_basis["blockedItems"][0]["recordId"],
        "member:cli-active-member"
    );
    assert_eq!(
        missing_basis["blockedItems"][0]["blockers"][0]["kind"],
        "active_member"
    );

    // 2. Supplying `legalBasis` succeeds with 200 OK and persists a valid sha256 digest.
    let legal_basis =
        "GDPR Art. 17(3)(b) active employment and workspace access audit accountability";
    let (status, ok_resp) = send_json(
        &app,
        Method::POST,
        &format!("/api/data-subject-requests/{dsr_id}/erasure/execute"),
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "exec-cli-member-with-basis",
            "targets": [
                { "evidenceClass": "people_records", "recordId": "member:cli-active-member" }
            ],
            "retainedLegalBases": [
                {
                    "evidenceClass": "people_records",
                    "recordId": "member:cli-active-member",
                    "legalBasis": legal_basis,
                }
            ],
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{ok_resp}");
    assert!(ok_resp["tombstones"].as_array().unwrap().is_empty());
    assert_eq!(ok_resp["retainedItems"].as_array().unwrap().len(), 1);
    let item = &ok_resp["retainedItems"][0];
    assert_eq!(item["evidenceClass"], "people_records");
    assert_eq!(item["recordId"], "member:cli-active-member");
    assert_eq!(item["legalBasis"], legal_basis);
    let digest = item["originalDigest"].as_str().unwrap();
    assert!(
        digest.starts_with("sha256:") && digest.len() == 7 + 64,
        "expected sha256:<64-hex> digest, got {digest}"
    );

    // Verify persisted row in `dsr_erasure_retained_items`.
    let (stored_digest, stored_basis): (String, String) = sqlx::query_as(
        "SELECT original_digest, legal_basis
         FROM dsr_erasure_retained_items
         WHERE workspace_id = $1 AND dsr_id = $2
           AND evidence_class = 'people_records' AND record_id = 'member:cli-active-member'",
    )
    .bind(&workspace)
    .bind(dsr_id.parse::<i64>().unwrap())
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(stored_digest, digest);
    assert_eq!(stored_basis, legal_basis);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn activity_hygiene_all_9_kinds_no_leaks_and_cross_workspace_404s() {
    let _job_guard = JOB_RUN_ONCE_GUARD.read().await;
    let pool = test_pool().await;
    let (_dir, _store, app) = build_signed_app(pool.clone());
    let ws_a = access::random_token().unwrap();
    let ws_b = access::random_token().unwrap();
    let op_a = sign_in_as(&pool, &app, &ws_a, "op-a", Role::Operator, &[]).await;
    let aud_a = sign_in_as(&pool, &app, &ws_a, "aud-a", Role::Reviewer, &[]).await;
    let op_b = sign_in_as(&pool, &app, &ws_b, "op-b", Role::Operator, &[]).await;

    let secret_email = "SENTINEL_SECRET_EMAIL@example.com";
    let secret_obs = "SENTINEL_OBS_DETAIL_ABC";

    // Trigger all 9 lifecycle event kinds in ws_a.
    let ctrl_a = create_control(&app, &ws_a, "op-a", &op_a, "ctrl-a", "A-1").await;
    let doc_elig = upload_document(
        &app,
        &ws_a,
        "op-a",
        &op_a,
        "doc-a-elig",
        "SecretDocElig",
        "secret-elig.pdf",
        "application/pdf",
        PDF_ORIGINAL,
    )
    .await;
    let doc_shared = upload_document(
        &app,
        &ws_a,
        "op-a",
        &op_a,
        "doc-a-shared",
        "SharedDoc",
        "shared.txt",
        "text/plain",
        format!("Confidential {secret_email}\n").as_bytes(),
    )
    .await;
    let pin_shared = pin_document(
        &app,
        &ws_a,
        "op-a",
        &op_a,
        &ctrl_a,
        &doc_shared,
        1,
        "pin-a-shared",
    )
    .await;

    insert_check_with_observation(
        &pool,
        &ws_a,
        "chk-a-elig",
        "2025-01-01T00:00:00Z",
        secret_obs,
    )
    .await;

    // 1. retention_rule_updated
    let (status, _) = send_json(
        &app,
        Method::PUT,
        "/api/retention/rules/connector_receipts",
        &op_a,
        Some(json!({ "workspaceId": ws_a, "memberId": "op-a", "retentionDays": 1, "reason": "Rule set" })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    // 2. retention_run_completed
    let (status, _) = send_json(
        &app,
        Method::POST,
        "/api/retention/run",
        &op_a,
        Some(json!({ "workspaceId": ws_a, "memberId": "op-a", "requestId": "act-run-1", "reason": "Purge expired" })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // Insert the shared check AFTER the retention run so it remains live for Engagement A.
    insert_check_with_observation(
        &pool,
        &ws_a,
        "chk-a-shared",
        "2026-01-12T00:00:00Z",
        "shared",
    )
    .await;
    let chk_shared_digest = fetch_check_revision_digest(&app, &op_a, "chk-a-shared").await;
    // 3. legal_hold_placed & 4. legal_hold_released
    let (status, hold_a) = send_json(
        &app,
        Method::POST,
        "/api/retention/legal-holds",
        &op_a,
        Some(json!({
            "workspaceId": ws_a,
            "memberId": "op-a",
            "requestId": "hold-a-1",
            "evidenceClass": "uploaded_documents",
            "recordId": format!("{doc_shared}:v1"),
            "title": "Hold A",
            "reason": "Counsel review",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let hold_a_id = hold_a["hold"]["id"].as_str().unwrap().to_owned();
    let (status, _) = send_json(
        &app,
        Method::POST,
        &format!("/api/retention/legal-holds/{hold_a_id}/release"),
        &op_a,
        Some(json!({ "workspaceId": ws_a, "memberId": "op-a", "requestId": "act-release-1", "reason": "Review closed" })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    // 5. evidence_redacted
    let (status, txt_red_a) = send_json(
        &app,
        Method::POST,
        &format!("/api/documents/{doc_shared}/versions/1/redactions/text"),
        &op_a,
        Some(json!({
            "workspaceId": ws_a,
            "memberId": "op-a",
            "requestId": "red-a-1",
            "redactedFields": ["email"],
            "redactTerms": [secret_email],
            "reason": "Mask email",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{txt_red_a}");
    let red_a_id = txt_red_a["redaction"]["id"].as_str().unwrap().to_owned();
    // 6. audit_export_restriction_updated + 7. audit_record_withdrawn + 8. audit_record_access_denied
    let (status, eng_a) = send_json(
        &app,
        Method::POST,
        "/api/audit-engagements",
        &op_a,
        Some(json!({
            "workspaceId": ws_a,
            "memberId": "op-a",
            "requestId": "eng-a-1",
            "title": "Engagement A",
            "periodFrom": "2026-01-01",
            "periodUntil": "2026-01-31",
            "accessStartsOn": "2026-01-01",
            "accessEndsOn": "2999-12-31",
            "reviewerMemberId": "aud-a",
            "selections": [
                { "kind": "check", "checkId": "chk-a-shared", "evidenceRevisionDigest": chk_shared_digest }
            ],
            "documentVersionSelections": [{ "controlId": ctrl_a, "pinId": pin_shared }],
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{eng_a}");
    let eng_a_id = eng_a["id"].as_str().unwrap().to_owned();
    release_engagement(&app, &ws_a, "op-a", &op_a, &eng_a_id).await;
    let (status, _) = send_json(
        &app,
        Method::PUT,
        &format!("/api/audit-engagements/{eng_a_id}/export-restrictions"),
        &op_a,
        Some(json!({
            "workspaceId": ws_a,
            "memberId": "op-a",
            "restrictedExportClasses": ["document_versions"],
            "reason": "Restrict documents",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, _) = send_json(
        &app,
        Method::POST,
        &format!("/api/audit-engagements/{eng_a_id}/checks/chk-a-shared/revisions/{chk_shared_digest}/withdraw"),
        &op_a,
        Some(json!({ "workspaceId": ws_a, "memberId": "op-a", "requestId": "act-withdraw-chk", "reason": "Withdraw check" })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, _) = send_json(
        &app,
        Method::GET,
        &format!(
            "/api/audit-engagements/{eng_a_id}/checks/chk-a-shared/revisions/{chk_shared_digest}"
        ),
        &aud_a,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    // 9. dsr_erasure_executed
    let (status, dsr_a) = send_json(
        &app,
        Method::POST,
        "/api/data-subject-requests",
        &op_a,
        Some(json!({
            "workspaceId": ws_a,
            "memberId": "op-a",
            "requestId": "dsr-a-1",
            "receivedOn": "2026-01-10",
            "intakeChannel": "email",
            "processingRole": "controller",
            "requesterType": "customer_user",
            "requestTypes": ["erasure"],
            "summary": "Erase eligible document",
            "ownerMemberId": "op-a",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{dsr_a}");
    let dsr_a_id = dsr_a["request"]["id"].as_str().unwrap().to_owned();
    let (status, _) = send_json(
        &app,
        Method::POST,
        &format!("/api/data-subject-requests/{dsr_a_id}/erasure/execute"),
        &op_a,
        Some(json!({
            "workspaceId": ws_a,
            "memberId": "op-a",
            "requestId": "erasure-a-1",
            "targets": [{ "evidenceClass": "uploaded_documents", "recordId": format!("{doc_elig}:v1") }],
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // Also verify default non-empty Activity reasons when optional reason is omitted on rule
    // update and document withdrawal (`356-17`).
    let (status, _) = send_json(
        &app,
        Method::PUT,
        "/api/retention/rules/uploaded_documents",
        &op_a,
        Some(json!({ "workspaceId": ws_a, "memberId": "op-a", "retentionDays": 365 })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, _) = send_json(
        &app,
        Method::POST,
        &format!("/api/audit-engagements/{eng_a_id}/documents/{doc_shared}/versions/1/withdraw"),
        &op_a,
        Some(json!({ "workspaceId": ws_a, "memberId": "op-a" })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // Verify all 9 lifecycle event kinds are present in GET /api/workspace/activity with
    // lifecycleEvent populated, non-empty reason on EVERY lifecycle event, and ZERO deleted content leaked!
    let activity = list_all_activity(&app, &op_a).await;
    let found_kinds: BTreeSet<&str> = activity.iter().filter_map(|e| e["kind"].as_str()).collect();
    for expected_kind in [
        "retention_rule_updated",
        "retention_run_completed",
        "legal_hold_placed",
        "legal_hold_released",
        "evidence_redacted",
        "audit_export_restriction_updated",
        "audit_record_withdrawn",
        "audit_record_access_denied",
        "dsr_erasure_executed",
    ] {
        assert!(
            found_kinds.contains(expected_kind),
            "missing activity event kind {expected_kind} in {found_kinds:?}"
        );
        let matching: Vec<&Value> = activity
            .iter()
            .filter(|e| e["kind"] == expected_kind)
            .collect();
        assert!(!matching.is_empty());
        for ev in matching {
            assert!(
                ev["lifecycleEvent"].is_object(),
                "expected lifecycleEvent detail on {expected_kind}: {ev}"
            );
            assert!(
                ev["lifecycleEvent"]["reason"]
                    .as_str()
                    .is_some_and(|r| !r.trim().is_empty()),
                "every {expected_kind} lifecycleEvent must carry a non-empty reason: {ev}"
            );
            assert!(ev["recordedAt"].is_string(), "{ev}");
            assert!(ev["member"].is_object(), "{ev}");
        }
    }
    let serialized = serde_json::to_string(&activity).unwrap();
    for sentinel in [secret_email, secret_obs, "SENTINEL_DOC_CONTENT_XYZ"] {
        assert!(
            !serialized.contains(sentinel),
            "Activity log must never leak deleted content ({sentinel})"
        );
    }

    // --- Cross-workspace isolation: byte-identical 404 {"error":"not_found"} on all new routes ---
    let expected_404 = (StatusCode::NOT_FOUND, br#"{"error":"not_found"}"#.to_vec());
    let missing_digest = format!("sha256:{}", "0".repeat(64));

    let cross_vs_missing: Vec<(Method, String, String, Option<Value>)> = vec![
        (
            Method::GET,
            format!("/api/retention/records/uploaded_documents/{doc_shared}:v1/status"),
            "/api/retention/records/uploaded_documents/999999999:v1/status".to_owned(),
            None,
        ),
        (
            Method::POST,
            format!("/api/retention/legal-holds/{hold_a_id}/release"),
            "/api/retention/legal-holds/999999999/release".to_owned(),
            Some(
                json!({ "workspaceId": ws_b, "memberId": "op-b", "requestId": "cross-rel", "reason": "Foreign release" }),
            ),
        ),
        (
            Method::GET,
            format!("/api/documents/{doc_shared}/versions/1/redactions"),
            "/api/documents/999999999/versions/1/redactions".to_owned(),
            None,
        ),
        (
            Method::POST,
            format!("/api/documents/{doc_shared}/versions/1/redactions/text"),
            "/api/documents/999999999/versions/1/redactions/text".to_owned(),
            Some(json!({
                "workspaceId": ws_b,
                "memberId": "op-b",
                "requestId": "cross-txt",
                "redactedFields": ["email"],
                "redactTerms": ["x"],
                "reason": "Cross workspace probe",
            })),
        ),
        (
            Method::GET,
            format!("/api/documents/{doc_shared}/versions/1/redactions/{red_a_id}/download"),
            "/api/documents/999999999/versions/1/redactions/999999999/download".to_owned(),
            None,
        ),
        (
            Method::GET,
            format!("/api/checks/chk-a-shared/revisions/{chk_shared_digest}/redactions"),
            format!("/api/checks/nonexistent/revisions/{missing_digest}/redactions"),
            None,
        ),
        (
            Method::POST,
            format!("/api/checks/chk-a-shared/revisions/{chk_shared_digest}/redactions"),
            format!("/api/checks/nonexistent/revisions/{missing_digest}/redactions"),
            Some(json!({
                "workspaceId": ws_b,
                "memberId": "op-b",
                "requestId": "cross-chk",
                "redactedFields": ["repository"],
                "reason": "Cross workspace probe",
            })),
        ),
        (
            Method::PUT,
            format!("/api/audit-engagements/{eng_a_id}/export-restrictions"),
            "/api/audit-engagements/nonexistent-eng/export-restrictions".to_owned(),
            Some(json!({
                "workspaceId": ws_b,
                "memberId": "op-b",
                "restrictedExportClasses": ["document_versions"],
                "reason": "Cross workspace probe",
            })),
        ),
        (
            Method::POST,
            format!(
                "/api/audit-engagements/{eng_a_id}/checks/chk-a-shared/revisions/{chk_shared_digest}/withdraw"
            ),
            format!(
                "/api/audit-engagements/nonexistent-eng/checks/nonexistent/revisions/{missing_digest}/withdraw"
            ),
            Some(
                json!({ "workspaceId": ws_b, "memberId": "op-b", "requestId": "cross-wd-chk", "reason": "Cross probe" }),
            ),
        ),
        (
            Method::POST,
            format!("/api/audit-engagements/{eng_a_id}/findings/f1/reports/r1/withdraw"),
            "/api/audit-engagements/nonexistent-eng/findings/f1/reports/r1/withdraw".to_owned(),
            Some(
                json!({ "workspaceId": ws_b, "memberId": "op-b", "requestId": "cross-wd-rep", "reason": "Cross probe" }),
            ),
        ),
        (
            Method::POST,
            format!("/api/data-subject-requests/{dsr_a_id}/erasure/execute"),
            "/api/data-subject-requests/999999999/erasure/execute".to_owned(),
            Some(json!({
                "workspaceId": ws_b,
                "memberId": "op-b",
                "requestId": "cross-dsr",
                "targets": [{ "evidenceClass": "uploaded_documents", "recordId": "1:v1" }],
            })),
        ),
    ];

    for (method, foreign_path, missing_path, body) in cross_vs_missing {
        let foreign_resp =
            send_bytes(&app, method.clone(), &foreign_path, &op_b, body.clone()).await;
        let missing_resp = send_bytes(&app, method.clone(), &missing_path, &op_b, body).await;
        assert_eq!(
            foreign_resp, expected_404,
            "foreign {method} {foreign_path} must return 404 not_found"
        );
        assert_eq!(
            foreign_resp, missing_resp,
            "foreign {method} {foreign_path} must be byte-identical to missing {missing_path}"
        );
    }
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn paused_installation_skips_scheduled_retention_job_without_deleting_anything() {
    let db = IsolatedDb::create().await;
    let pool = db.pool.clone();
    let result = AssertUnwindSafe(async move {
        let (_dir, store, app) = build_signed_app(pool.clone());
        let workspace = access::random_token().unwrap();
        let operator = sign_in_as(&pool, &app, &workspace, "operator", Role::Operator, &[]).await;

        let doc_bytes = b"%PDF-1.7 paused installation must keep this file";
        let doc_id = upload_document(
            &app,
            &workspace,
            "operator",
            &operator,
            "doc-paused",
            "PausedDoc",
            "paused.pdf",
            "application/pdf",
            doc_bytes,
        )
        .await;
        let (status, _) = send_json(
            &app,
            Method::PUT,
            "/api/retention/rules/uploaded_documents",
            &operator,
            Some(json!({
                "workspaceId": workspace,
                "memberId": "operator",
                "retentionDays": 1,
            })),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        sqlx::query(
            "UPDATE evidence_document_versions
             SET uploaded_at = '2025-01-01T00:00:00Z', retention_due_at = '2025-01-02T00:00:00Z'
             WHERE workspace_id = $1 AND document_id = $2",
        )
        .bind(&workspace)
        .bind(doc_id.parse::<i64>().unwrap())
        .execute(&pool)
        .await
        .unwrap();

        // Mark installation as restored/paused and reconcile.
        let backup_at: DateTime<Utc> = "2026-12-06T18:30:00Z".parse().unwrap();
        {
            let mut tx = pool.begin().await.unwrap();
            installation_identity::mark_restored(&mut tx, backup_at, Some(&"c".repeat(64)))
                .await
                .unwrap();
            tx.commit().await.unwrap();
        }
        let reconciled = installation_identity::reconcile_on_startup(&pool, ORIGIN)
            .await
            .unwrap();
        assert!(reconciled.collection_paused);
        assert!(installation_identity::is_paused(&pool).await.unwrap());

        // Scheduled retention job must skip completely and delete 0 records!
        let _job_guard = JOB_RUN_ONCE_GUARD.write().await;
        let deleted = job::run_once(&pool, Some(&store)).await.unwrap();
        assert_eq!(deleted, 0);
        assert!(store.read(&sha256_hex_bytes(doc_bytes)).await.is_ok());

        let tombstones: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM evidence_retention_tombstones WHERE workspace_id = $1",
        )
        .bind(&workspace)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(tombstones, 0);
    })
    .catch_unwind()
    .await;
    db.cleanup().await;
    if let Err(payload) = result {
        std::panic::resume_unwind(payload);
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

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn challenger_p0_1_text_redaction_single_pass_and_max_bytes_guard() {
    let _job_guard = JOB_RUN_ONCE_GUARD.read().await;
    let pool = test_pool().await;
    let (_dir, _store, app) =
        build_signed_app_with_limits(pool.clone(), DocumentLimits::default().with_max_bytes(128));
    let workspace = access::random_token().unwrap();
    let operator = sign_in_as(&pool, &app, &workspace, "operator", Role::Operator, &[]).await;

    // (a1) 1-byte "x" with 21 nested substrings of "[REDACTED]" completes in O(n) -> "[REDACTED]".
    let one_doc = upload_document(
        &app,
        &workspace,
        "operator",
        &operator,
        "p01-one",
        "OneByte",
        "one.txt",
        "text/plain",
        b"x",
    )
    .await;
    let nested_terms = json!([
        "x", "redacted", "redact", "acted", "red", "act", "ted", "ed", "re", "da", "ct", "te",
        "ac", "e", "d", "r", "a", "c", "t", "[", "]"
    ]);
    let (status, one_red) = send_json(
        &app,
        Method::POST,
        &format!("/api/documents/{one_doc}/versions/1/redactions/text"),
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "p01-red-one",
            "redactedFields": ["token"],
            "redactTerms": nested_terms,
            "reason": "Single-pass guard regression",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{one_red}");
    let one_red_id = one_red["redaction"]["id"].as_str().unwrap();
    let (status, _, one_bytes) = raw_request(
        &app,
        Method::GET,
        &format!("/api/documents/{one_doc}/versions/1/redactions/{one_red_id}/download"),
        &operator,
        None,
        Vec::new(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(one_bytes, b"[REDACTED]");

    // (a2) Overlapping placeholder substring ("red") must not corrupt earlier "[REDACTED]" output.
    let team_doc = upload_document(
        &app,
        &workspace,
        "operator",
        &operator,
        "p01-team",
        "TeamTxt",
        "team.txt",
        "text/plain",
        b"alice@example.com, red team",
    )
    .await;
    let (status, team_red) = send_json(
        &app,
        Method::POST,
        &format!("/api/documents/{team_doc}/versions/1/redactions/text"),
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "p01-red-team",
            "redactedFields": ["email", "team"],
            "redactTerms": ["alice@example.com", "red"],
            "reason": "Mask email and team label",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{team_red}");
    let team_red_id = team_red["redaction"]["id"].as_str().unwrap();
    let (status, _, team_bytes) = raw_request(
        &app,
        Method::GET,
        &format!("/api/documents/{team_doc}/versions/1/redactions/{team_red_id}/download"),
        &operator,
        None,
        Vec::new(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(team_bytes, b"[REDACTED], [REDACTED] team");

    // (b) Expansion past DocumentLimits.max_bytes() fails fast with 413 document_too_large.
    let expand_doc = upload_document(
        &app,
        &workspace,
        "operator",
        &operator,
        "p01-expand",
        "NearLimitTxt",
        "expand.txt",
        "text/plain",
        &[b'a'; 64],
    )
    .await;
    let (status, too_large) = send_json(
        &app,
        Method::POST,
        &format!("/api/documents/{expand_doc}/versions/1/redactions/text"),
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "p01-red-expand",
            "redactedFields": ["content"],
            "redactTerms": ["a"],
            "reason": "Exceeds byte limit during text expansion",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE, "{too_large}");
    assert_eq!(too_large["error"], "document_too_large");
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn challenger_p0_2_draft_and_expired_engagements_never_bypass_guard_or_leak_drafts() {
    let _job_guard = JOB_RUN_ONCE_GUARD.read().await;
    let pool = test_pool().await;
    let (_dir, _store, app) = build_signed_app(pool.clone());
    let workspace = access::random_token().unwrap();
    let operator = sign_in_as(&pool, &app, &workspace, "operator", Role::Operator, &[]).await;
    let reviewer = sign_in_as(&pool, &app, &workspace, "reviewer", Role::Reviewer, &[]).await;

    insert_check_with_observation(
        &pool,
        &workspace,
        "chk-p02-main",
        "2026-01-12T00:00:00Z",
        "sensitive.p02@example.com",
    )
    .await;
    insert_check_with_observation(
        &pool,
        &workspace,
        "chk-p02-draft",
        "2026-01-12T00:00:00Z",
        "draft.only@example.com",
    )
    .await;

    // Grant direct review access ONLY to chk-p02-main (not chk-p02-draft).
    sqlx::query(
        "INSERT INTO review_grants (workspace_id, member_id, check_id)
         VALUES ($1, 'reviewer', 'chk-p02-main')",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();

    let main_digest = fetch_check_revision_digest(&app, &operator, "chk-p02-main").await;
    let draft_digest = fetch_check_revision_digest(&app, &operator, "chk-p02-draft").await;

    // Engagement A: open, released, RESTRICTED on check_receipts.
    let (status, eng_a) = send_json(
        &app,
        Method::POST,
        "/api/audit-engagements",
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "p02-eng-a",
            "title": "Restricted Open Engagement A",
            "periodFrom": "2026-01-01",
            "periodUntil": "2026-01-31",
            "accessStartsOn": "2026-01-01",
            "accessEndsOn": "2999-12-31",
            "reviewerMemberId": "reviewer",
            "selections": [{
                "kind": "check",
                "checkId": "chk-p02-main",
                "evidenceRevisionDigest": main_digest,
            }],
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{eng_a}");
    let eng_a_id = eng_a["id"].as_str().unwrap().to_owned();
    release_engagement(&app, &workspace, "operator", &operator, &eng_a_id).await;
    let (status, _) = send_json(
        &app,
        Method::PUT,
        &format!("/api/audit-engagements/{eng_a_id}/export-restrictions"),
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "restrictedExportClasses": ["check_receipts"],
            "reason": "Require redacted checks",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // Engagement B: UNRELEASED DRAFT unrestricted selecting chk-p02-main.
    let (status, eng_b) = send_json(
        &app,
        Method::POST,
        "/api/audit-engagements",
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "p02-eng-b",
            "title": "Unreleased Draft Unrestricted B",
            "periodFrom": "2026-01-01",
            "periodUntil": "2026-01-31",
            "accessStartsOn": "2026-01-01",
            "accessEndsOn": "2999-12-31",
            "reviewerMemberId": "reviewer",
            "selections": [{
                "kind": "check",
                "checkId": "chk-p02-main",
                "evidenceRevisionDigest": main_digest,
            }],
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{eng_b}");

    // Engagement C: RELEASED unrestricted, but EXPIRED access window.
    let (status, eng_c) = send_json(
        &app,
        Method::POST,
        "/api/audit-engagements",
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "p02-eng-c",
            "title": "Expired Window Unrestricted C",
            "periodFrom": "2026-01-01",
            "periodUntil": "2026-01-31",
            "accessStartsOn": "2026-01-01",
            "accessEndsOn": "2999-12-31",
            "reviewerMemberId": "reviewer",
            "selections": [{
                "kind": "check",
                "checkId": "chk-p02-main",
                "evidenceRevisionDigest": main_digest,
            }],
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{eng_c}");
    let eng_c_id = eng_c["id"].as_str().unwrap().to_owned();
    release_engagement(&app, &workspace, "operator", &operator, &eng_c_id).await;
    sqlx::query(
        "UPDATE audit_engagements
         SET access_starts_on = DATE '2020-01-01', access_ends_on = DATE '2020-01-31'
         WHERE workspace_id = $1 AND id = $2",
    )
    .bind(&workspace)
    .bind(&eng_c_id)
    .execute(&pool)
    .await
    .unwrap();

    // Neither draft B nor expired C may bypass restricted open engagement A.
    let (status, get_denied) = send_json(
        &app,
        Method::GET,
        "/api/checks/chk-p02-main",
        &reviewer,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{get_denied}");
    assert_eq!(get_denied["error"], "unredacted_export_restricted");

    let (status, export_denied) = send_json(
        &app,
        Method::POST,
        "/api/checks/chk-p02-main/export",
        &reviewer,
        Some(json!({ "workspaceId": workspace })),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{export_denied}");
    assert_eq!(export_denied["error"], "unredacted_export_restricted");

    // Draft existence oracle: chk-p02-draft is ONLY in unreleased restricted draft D (no grant).
    let (status, eng_d) = send_json(
        &app,
        Method::POST,
        "/api/audit-engagements",
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "p02-eng-d",
            "title": "Unreleased Restricted Draft D",
            "periodFrom": "2026-01-01",
            "periodUntil": "2026-01-31",
            "accessStartsOn": "2026-01-01",
            "accessEndsOn": "2999-12-31",
            "reviewerMemberId": "reviewer",
            "selections": [
                {
                    "kind": "check",
                    "checkId": "chk-p02-draft",
                    "evidenceRevisionDigest": draft_digest
                }
            ],
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{eng_d}");
    let eng_d_id = eng_d["id"].as_str().unwrap().to_owned();
    let (status, _) = send_json(
        &app,
        Method::PUT,
        &format!("/api/audit-engagements/{eng_d_id}/export-restrictions"),
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "restrictedExportClasses": ["check_receipts"],
            "reason": "Draft restriction before release",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let (status, draft_probe) = send_json(
        &app,
        Method::GET,
        "/api/checks/chk-p02-draft",
        &reviewer,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{draft_probe}");
    assert_eq!(draft_probe["error"], "not_found");

    let draft_denials: i64 = sqlx::query_scalar(
        "SELECT count(*)
         FROM access_events e
         JOIN evidence_lifecycle_event_details d
           ON (d.workspace_id, d.id) = (e.workspace_id, e.lifecycle_event_id)
         WHERE e.workspace_id = $1
           AND e.kind = 'audit_record_access_denied'
           AND d.target_ref = 'chk-p02-draft'",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(
        draft_denials, 0,
        "unreleased draft probe must emit zero audit_record_access_denied events"
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn challenger_p1_1_reviewer_metadata_and_withdrawn_report_feedback_guards() {
    let _job_guard = JOB_RUN_ONCE_GUARD.read().await;
    let pool = test_pool().await;
    let (_dir, _store, app) = build_signed_app(pool.clone());
    let workspace = access::random_token().unwrap();
    let operator = sign_in_as(&pool, &app, &workspace, "operator", Role::Operator, &[]).await;
    let auditor = sign_in_as(&pool, &app, &workspace, "auditor", Role::Reviewer, &[]).await;
    let tester = sign_in_as(&pool, &app, &workspace, "tester", Role::Tester, &[]).await;

    // Connector checks under okta.admin-mfa (one open/visible, one restricted, one withdrawn).
    for (check_id, title, repo, target_id) in [
        (
            "chk-p11-ok",
            "Okta MFA open check",
            "public.okta.example",
            "org-open",
        ),
        (
            "chk-p11-restr",
            "PR #42 by alice.secret@acme.com",
            "acme/payroll-secret",
            "org-secret",
        ),
        (
            "chk-p11-withdrawn",
            "Withdrawn check bob.secret@acme.com",
            "acme/withdrawn-secret",
            "org-withdrawn",
        ),
    ] {
        sqlx::query(
            "INSERT INTO checks
                 (workspace_id, id, title, description, repository, checked_at, status, rule)
             VALUES ($1, $2, $3, 'Connector check', $4, '2026-01-12T00:00:00Z'::timestamptz,
                     'passed', 'okta.admin-mfa')",
        )
        .bind(&workspace)
        .bind(check_id)
        .bind(title)
        .bind(repo)
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO observations
                 (workspace_id, id, check_id, label, detail, recorded_at, source)
             VALUES ($1, $2, $3, 'Scope', $4, '2026-01-12T00:00:00Z'::timestamptz,
                     'https://okta.example')",
        )
        .bind(&workspace)
        .bind(format!("obs-{check_id}"))
        .bind(check_id)
        .bind(title)
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO connector_check_records
                 (workspace_id, check_id, provider, rule_id, rule_version, target_id, target_name,
                  coverage, coverage_reasons, record)
             VALUES ($1, $2, 'okta', 'okta.admin-mfa', 'okta.admin-mfa@1', $3, $4,
                     'complete', '{}', '{\"run\":{\"requestedScope\":[]}}'::jsonb)",
        )
        .bind(&workspace)
        .bind(check_id)
        .bind(target_id)
        .bind(repo)
        .execute(&pool)
        .await
        .unwrap();
    }

    // Two self-reported custom-rule checks so selfReported is populated on receipts.
    insert_custom_rule_with_result(
        &pool,
        &workspace,
        "backups.p11-secret",
        "chk-p11-custom-restr",
        "payroll-secret-subject",
        "2026-01-12T00:00:00Z",
    )
    .await;
    insert_custom_rule_with_result(
        &pool,
        &workspace,
        "backups.p11-secret",
        "chk-p11-custom-wd",
        "withdrawn-custom-subject",
        "2026-01-12T00:00:00Z",
    )
    .await;

    // Grant direct review_grants to auditor on all checks to exercise summary/overview filtering.
    for check_id in [
        "chk-p11-ok",
        "chk-p11-restr",
        "chk-p11-withdrawn",
        "chk-p11-custom-restr",
        "chk-p11-custom-wd",
    ] {
        sqlx::query(
            "INSERT INTO review_grants (workspace_id, member_id, check_id)
             VALUES ($1, 'auditor', $2)",
        )
        .bind(&workspace)
        .bind(check_id)
        .execute(&pool)
        .await
        .unwrap();
    }

    let ok_digest = fetch_check_revision_digest(&app, &operator, "chk-p11-ok").await;
    let restr_digest = fetch_check_revision_digest(&app, &operator, "chk-p11-restr").await;
    let wd_digest = fetch_check_revision_digest(&app, &operator, "chk-p11-withdrawn").await;
    let custom_restr_digest =
        fetch_check_revision_digest(&app, &operator, "chk-p11-custom-restr").await;
    let custom_wd_digest = fetch_check_revision_digest(&app, &operator, "chk-p11-custom-wd").await;

    // Create an external finding + report so we can test feedback on a withdrawn report.
    let (status, finding_resp) = send_json(
        &app,
        Method::POST,
        "/api/external-findings",
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "p11-finding",
            "title": "P1-1 External Finding",
            "scope": "Billing API",
            "testerMemberId": "tester",
            "remediationOwnerMemberId": "operator",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{finding_resp}");
    let finding_id = finding_resp["id"].as_str().unwrap().to_owned();

    let rf_uri = format!(
        "/api/external-findings/{finding_id}/report-files?workspaceId={workspace}&memberId=tester\
         &requestId=p11-rf&fileName=p11-report.pdf"
    );
    let (status, _, rf_bytes) = raw_request(
        &app,
        Method::POST,
        &rf_uri,
        &tester,
        Some("application/pdf"),
        PDF_REPORT.to_vec(),
    )
    .await;
    let rf_json: Value = serde_json::from_slice(&rf_bytes).unwrap();
    assert_eq!(status, StatusCode::CREATED, "{rf_json}");
    let report_file_id = rf_json["id"].as_str().unwrap().to_owned();

    let (status, report_resp) = send_json(
        &app,
        Method::POST,
        &format!("/api/external-findings/{finding_id}/reports"),
        &tester,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "tester",
            "requestId": "p11-report",
            "assessedOn": "2026-01-12",
            "reportFileId": report_file_id,
            "summary": "Withdrawn assessment report",
            "outcome": "finding_confirmed",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{report_resp}");
    let report_id = report_resp["id"].as_str().unwrap().to_owned();

    // Open unrestricted engagement holding only chk-p11-ok.
    let (status, eng_open) = send_json(
        &app,
        Method::POST,
        "/api/audit-engagements",
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "p11-eng-open",
            "title": "Unrestricted Open Engagement",
            "periodFrom": "2026-01-01",
            "periodUntil": "2026-01-31",
            "accessStartsOn": "2026-01-01",
            "accessEndsOn": "2999-12-31",
            "reviewerMemberId": "auditor",
            "selections": [
                { "kind": "check", "checkId": "chk-p11-ok", "evidenceRevisionDigest": ok_digest }
            ],
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{eng_open}");
    let eng_open_id = eng_open["id"].as_str().unwrap().to_owned();
    release_engagement(&app, &workspace, "operator", &operator, &eng_open_id).await;

    // Restricted engagement holding restricted + withdrawn checks and external report.
    let (status, eng_restr) = send_json(
        &app,
        Method::POST,
        "/api/audit-engagements",
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "p11-eng-restr",
            "title": "Restricted Engagement",
            "periodFrom": "2026-01-01",
            "periodUntil": "2026-01-31",
            "accessStartsOn": "2026-01-01",
            "accessEndsOn": "2999-12-31",
            "reviewerMemberId": "auditor",
            "selections": [
                {
                    "kind": "check",
                    "checkId": "chk-p11-restr",
                    "evidenceRevisionDigest": restr_digest
                },
                {
                    "kind": "check",
                    "checkId": "chk-p11-withdrawn",
                    "evidenceRevisionDigest": wd_digest
                },
                {
                    "kind": "check",
                    "checkId": "chk-p11-custom-restr",
                    "evidenceRevisionDigest": custom_restr_digest
                },
                {
                    "kind": "check",
                    "checkId": "chk-p11-custom-wd",
                    "evidenceRevisionDigest": custom_wd_digest
                },
                { "kind": "report", "findingId": finding_id, "reportId": report_id }
            ],
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{eng_restr}");
    let eng_restr_id = eng_restr["id"].as_str().unwrap().to_owned();
    release_engagement(&app, &workspace, "operator", &operator, &eng_restr_id).await;

    let (status, _) = send_json(
        &app,
        Method::PUT,
        &format!("/api/audit-engagements/{eng_restr_id}/export-restrictions"),
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "restrictedExportClasses": ["check_receipts"],
            "reason": "Restrict check receipts",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let base = format!("/api/audit-engagements/{eng_restr_id}");
    for (idx, withdraw_path) in [
        format!("{base}/checks/chk-p11-withdrawn/revisions/{wd_digest}/withdraw"),
        format!("{base}/checks/chk-p11-custom-wd/revisions/{custom_wd_digest}/withdraw"),
        format!("{base}/findings/{finding_id}/reports/{report_id}/withdraw"),
    ]
    .into_iter()
    .enumerate()
    {
        let (status, resp) = send_json(
            &app,
            Method::POST,
            &withdraw_path,
            &operator,
            Some(json!({
                "workspaceId": workspace,
                "memberId": "operator",
                "requestId": format!("p11-withdraw-{idx}"),
                "reason": "Withdrawn from engagement",
            })),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{withdraw_path}: {resp}");
    }

    // 1. GET /api/check-summaries and GET /api/overview exclude restricted & withdrawn checks.
    let (status, summaries) =
        send_json(&app, Method::GET, "/api/check-summaries", &auditor, None).await;
    assert_eq!(status, StatusCode::OK, "{summaries}");
    let summary_ids: Vec<&str> = summaries["checks"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|c| c["id"].as_str())
        .collect();
    assert_eq!(summary_ids, vec!["chk-p11-ok"]);
    let summaries_text = summaries.to_string();
    assert!(!summaries_text.contains("alice.secret@acme.com"));
    assert!(!summaries_text.contains("acme/payroll-secret"));

    let (status, search_resp) = send_json(
        &app,
        Method::GET,
        "/api/check-summaries?search=alice.secret",
        &auditor,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{search_resp}");
    assert!(search_resp["checks"].as_array().unwrap().is_empty());

    let (status, overview) = send_json(&app, Method::GET, "/api/overview", &auditor, None).await;
    assert_eq!(status, StatusCode::OK, "{overview}");
    assert_eq!(overview["total"], 1);
    let overview_text = overview.to_string();
    assert!(!overview_text.contains("alice.secret@acme.com"));
    assert!(!overview_text.contains("acme/payroll-secret"));

    // 2. GET /api/test-catalog/{ruleId} and GET /api/custom-rules/{ruleId} exclude them too.
    let (status, catalog_detail) = send_json(
        &app,
        Method::GET,
        "/api/test-catalog/okta.admin-mfa",
        &auditor,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{catalog_detail}");
    let run_ids: Vec<&str> = catalog_detail["runs"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|r| r["checkId"].as_str())
        .collect();
    assert_eq!(run_ids, vec!["chk-p11-ok"]);
    let catalog_text = catalog_detail.to_string();
    assert!(!catalog_text.contains("acme/payroll-secret"));
    assert!(!catalog_text.contains("acme/withdrawn-secret"));

    let (status, custom_detail) = send_json(
        &app,
        Method::GET,
        "/api/custom-rules/backups.p11-secret",
        &auditor,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{custom_detail}");

    // 3. GET /api/audit-engagements/{id} hides unredacted title & selfReported on missing/withdrawn
    //    and derives selfReported from redacted payload once redacted.
    let (status, detail_before) = send_json(
        &app,
        Method::GET,
        &format!("/api/audit-engagements/{eng_restr_id}"),
        &auditor,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{detail_before}");
    let selections_before = detail_before["selections"].as_array().unwrap();
    let restr_missing = selections_before
        .iter()
        .find(|s| s["checkId"] == "chk-p11-restr")
        .unwrap();
    assert_eq!(restr_missing["redactionMissing"], true);
    let restr_title = restr_missing["title"].as_str().unwrap_or_default();
    assert!(!restr_title.contains("alice.secret@acme.com"));

    let custom_missing = selections_before
        .iter()
        .find(|s| s["checkId"] == "chk-p11-custom-restr")
        .unwrap();
    assert_eq!(custom_missing["redactionMissing"], true);
    assert!(
        custom_missing
            .get("selfReported")
            .is_none_or(Value::is_null)
    );
    assert!(
        !custom_missing["title"]
            .as_str()
            .unwrap_or_default()
            .contains("payroll-secret-subject")
    );

    let custom_withdrawn = selections_before
        .iter()
        .find(|s| s["checkId"] == "chk-p11-custom-wd")
        .unwrap();
    assert!(custom_withdrawn["withdrawnAt"].is_string());
    assert!(
        custom_withdrawn
            .get("selfReported")
            .is_none_or(Value::is_null)
    );
    assert!(
        !custom_withdrawn["title"]
            .as_str()
            .unwrap_or_default()
            .contains("withdrawn-custom-subject")
    );

    // Now redact both title and selfReported on chk-p11-custom-restr and verify detail again.
    let (status, red_resp) = send_json(
        &app,
        Method::POST,
        &format!("/api/checks/chk-p11-custom-restr/revisions/{custom_restr_digest}/redactions"),
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "p11-red-custom",
            "redactedFields": ["title", "selfReported"],
            "reason": "Mask custom check title and selfReported",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{red_resp}");

    let (status, detail_after) = send_json(
        &app,
        Method::GET,
        &format!("/api/audit-engagements/{eng_restr_id}"),
        &auditor,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{detail_after}");
    let custom_redacted = detail_after["selections"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["checkId"] == "chk-p11-custom-restr")
        .unwrap();
    assert_eq!(custom_redacted["redacted"], true);
    assert_eq!(custom_redacted["title"], "[REDACTED]");
    assert!(
        custom_redacted
            .get("selfReported")
            .is_none_or(Value::is_null),
        "masked selfReported must not leak unredacted object: {custom_redacted}"
    );

    // 4. POST /api/audit-engagements/{id}/feedback on withdrawn report -> 403 + denial log.
    let (status, fb_denied) = send_json(
        &app,
        Method::POST,
        &format!("/api/audit-engagements/{eng_restr_id}/feedback"),
        &auditor,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "auditor",
            "requestId": "p11-fb-withdrawn-report",
            "action": "follow_up",
            "selection": { "kind": "report", "findingId": finding_id, "reportId": report_id },
            "prompt": "Question on withdrawn report",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{fb_denied}");
    assert_eq!(fb_denied["error"], "audit_record_withdrawn");

    let report_denials: i64 = sqlx::query_scalar(
        "SELECT count(*)
         FROM access_events e
         JOIN evidence_lifecycle_event_details d
           ON (d.workspace_id, d.id) = (e.workspace_id, e.lifecycle_event_id)
         WHERE e.workspace_id = $1
           AND e.kind = 'audit_record_access_denied'
           AND d.target_kind = 'external_report'",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(
        report_denials, 1,
        "withdrawn report feedback refusal must commit audit_record_access_denied"
    );

    // 5. POST /api/audit-engagements/{id}/feedback on restricted check missing redaction -> 403 + denial log (`356-15`).
    let (status, fb_restr) = send_json(
        &app,
        Method::POST,
        &format!("/api/audit-engagements/{eng_restr_id}/feedback"),
        &auditor,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "auditor",
            "requestId": "p11-fb-restricted-check",
            "action": "follow_up",
            "selection": { "kind": "check", "checkId": "chk-p11-restr", "evidenceRevisionDigest": restr_digest },
            "prompt": "Question on unredacted restricted check",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{fb_restr}");
    assert_eq!(fb_restr["error"], "unredacted_export_restricted");

    let restr_check_denials: i64 = sqlx::query_scalar(
        "SELECT count(*)
         FROM access_events e
         JOIN evidence_lifecycle_event_details d
           ON (d.workspace_id, d.id) = (e.workspace_id, e.lifecycle_event_id)
         WHERE e.workspace_id = $1
           AND e.kind = 'audit_record_access_denied'
           AND d.target_kind = 'check_receipt'
           AND d.target_ref = 'chk-p11-restr'
           AND d.reason = 'unredacted_export_restricted'",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(
        restr_check_denials, 1,
        "restricted check feedback refusal must commit audit_record_access_denied"
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn challenger_p1_2_restricted_redacted_then_withdrawn_doc_verifies_offline() {
    let _job_guard = JOB_RUN_ONCE_GUARD.read().await;
    let pool = test_pool().await;
    let (_dir, _store, app) = build_signed_app(pool.clone());
    let workspace = access::random_token().unwrap();
    let operator = sign_in_as(&pool, &app, &workspace, "operator", Role::Operator, &[]).await;
    let _auditor = sign_in_as(&pool, &app, &workspace, "auditor", Role::Reviewer, &[]).await;

    let control_id =
        create_control(&app, &workspace, "operator", &operator, "p12-ctrl", "CC6.1").await;
    let doc_id = upload_document(
        &app,
        &workspace,
        "operator",
        &operator,
        "p12-doc",
        "RedactedThenWithdrawn",
        "evidence.pdf",
        "application/pdf",
        PDF_ORIGINAL,
    )
    .await;
    let pin_id = pin_document(
        &app,
        &workspace,
        "operator",
        &operator,
        &control_id,
        &doc_id,
        1,
        "p12-pin",
    )
    .await;

    let (status, eng) = send_json(
        &app,
        Method::POST,
        "/api/audit-engagements",
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "p12-eng",
            "title": "Restricted Withdrawn Doc Engagement",
            "periodFrom": "2026-01-01",
            "periodUntil": "2026-01-31",
            "accessStartsOn": "2026-01-01",
            "accessEndsOn": "2999-12-31",
            "reviewerMemberId": "auditor",
            "selections": [],
            "documentVersionSelections": [{ "controlId": control_id, "pinId": pin_id }],
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{eng}");
    let eng_id = eng["id"].as_str().unwrap().to_owned();
    release_engagement(&app, &workspace, "operator", &operator, &eng_id).await;

    // Restrict document_versions, upload a redacted derivative, then withdraw the version.
    let (status, _) = send_json(
        &app,
        Method::PUT,
        &format!("/api/audit-engagements/{eng_id}/export-restrictions"),
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "restrictedExportClasses": ["document_versions"],
            "reason": "Require redacted document derivatives",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let red_uri = format!(
        "/api/documents/{doc_id}/versions/1/redactions?workspaceId={workspace}&memberId=operator\
         &requestId=p12-red&fileName=redacted.pdf&sha256={}&redactedFields=email\
         &reason=Mask%20email",
        sha256_prefixed_bytes(PDF_REDACTED)
    );
    let (status, _, red_body) = raw_request(
        &app,
        Method::POST,
        &red_uri,
        &operator,
        Some("application/pdf"),
        PDF_REDACTED.to_vec(),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::CREATED,
        "{}",
        String::from_utf8_lossy(&red_body)
    );

    let (status, wd_resp) = send_json(
        &app,
        Method::POST,
        &format!("/api/audit-engagements/{eng_id}/documents/{doc_id}/versions/1/withdraw"),
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "reason": "Withdrawn after redaction",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{wd_resp}");

    // Export handoff ZIP and verify offline: withdrawn metadata, redacted=false, file=null.
    let (status, zip_bytes) = send_bytes(
        &app,
        Method::POST,
        &format!("/api/audit-engagements/{eng_id}/export"),
        &operator,
        Some(json!({ "workspaceId": workspace, "memberId": "operator" })),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "{}",
        String::from_utf8_lossy(&zip_bytes)
    );

    let report = handoff_package::verify::verify(&mut Cursor::new(&zip_bytes), None);
    assert!(
        report.passed(),
        "withdrawn redacted document handoff must verify cleanly offline: {report:?}"
    );
    let handoff = read_zip_json(&zip_bytes, "handoff.json");
    let doc_entry = &handoff["documentVersions"][0];
    assert!(doc_entry["withdrawnAt"].is_string(), "{doc_entry}");
    assert!(
        !doc_entry["redacted"].as_bool().unwrap_or(false),
        "withdrawn document entry must not claim redacted=true: {doc_entry}"
    );
    assert!(
        doc_entry.get("file").is_none_or(Value::is_null),
        "withdrawn document entry must have no file: {doc_entry}"
    );
    assert!(
        handoff
            .get("redactions")
            .is_none_or(|v| v.as_array().is_some_and(Vec::is_empty)),
        "withdrawn document must not emit redactions ledger entry: {handoff}"
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn challenger_p1_3_tombstoned_custom_rule_hidden_and_doc_rejected_on_publish_and_pin() {
    let _job_guard = JOB_RUN_ONCE_GUARD.read().await;
    let pool = test_pool().await;
    let (_dir, store, app) = build_signed_app(pool.clone());
    let workspace = access::random_token().unwrap();
    let operator = sign_in_as(&pool, &app, &workspace, "operator", Role::Operator, &[]).await;

    let control_id =
        create_control(&app, &workspace, "operator", &operator, "p13-ctrl", "CC7.2").await;
    let doc_bytes = format!("%PDF-1.7 p13 tombstoned doc {workspace}").into_bytes();
    let doc_id = upload_document(
        &app,
        &workspace,
        "operator",
        &operator,
        "p13-doc",
        "TombstonedDoc",
        "tombstoned.pdf",
        "application/pdf",
        &doc_bytes,
    )
    .await;

    insert_custom_rule_with_result(
        &pool,
        &workspace,
        "backups.p13-erased",
        "chk-p13-custom",
        "erased.subject@acme.com",
        "2025-01-01T00:00:00Z",
    )
    .await;

    // Confirm custom rule result is visible before tombstoning.
    let (status, before_detail) = send_json(
        &app,
        Method::GET,
        "/api/custom-rules/backups.p13-erased",
        &operator,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{before_detail}");
    assert_eq!(before_detail["results"].as_array().unwrap().len(), 1);

    // Configure 1-day retention on connector_receipts and uploaded_documents, backdate, and run.
    for class in ["connector_receipts", "uploaded_documents"] {
        let (status, resp) = send_json(
            &app,
            Method::PUT,
            &format!("/api/retention/rules/{class}"),
            &operator,
            Some(json!({
                "workspaceId": workspace,
                "memberId": "operator",
                "retentionDays": 1,
            })),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{resp}");
    }
    sqlx::query(
        "UPDATE evidence_document_versions
         SET uploaded_at = '2025-01-01T00:00:00Z', retention_due_at = '2025-01-02T00:00:00Z'
         WHERE workspace_id = $1 AND document_id = $2",
    )
    .bind(&workspace)
    .bind(doc_id.parse::<i64>().unwrap())
    .execute(&pool)
    .await
    .unwrap();

    let (status, run_resp) = send_json(
        &app,
        Method::POST,
        "/api/retention/run",
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "p13-run-1",
            "reason": "Tombstone custom check and document",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{run_resp}");
    assert_eq!(run_resp["deletedCount"], 2, "{run_resp}");
    assert!(store.read(&sha256_hex_bytes(&doc_bytes)).await.is_err());

    // 1. Tombstoned custom_rule_results row is deleted and hidden from list & detail endpoints.
    let crr_count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM custom_rule_results
         WHERE workspace_id = $1 AND check_id = 'chk-p13-custom'",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(crr_count, 0);

    let (status, list_after) = send_json(
        &app,
        Method::GET,
        "/api/test-catalog/custom-rules",
        &operator,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{list_after}");
    let rule_entry = list_after["rules"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["rule"]["id"] == "backups.p13-erased")
        .unwrap();
    assert_eq!(rule_entry["results"]["subjects"], 0);
    assert_eq!(rule_entry["state"], "not_reported");
    assert!(!list_after.to_string().contains("erased.subject@acme.com"));

    let (status, detail_after) = send_json(
        &app,
        Method::GET,
        "/api/custom-rules/backups.p13-erased",
        &operator,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{detail_after}");
    assert!(detail_after["results"].as_array().unwrap().is_empty());
    assert!(!detail_after.to_string().contains("erased.subject@acme.com"));

    // 2. Tombstoned document version is rejected with 409 evidence_tombstoned on publish and pin.
    let (status, tc_explicit) = send_json(
        &app,
        Method::POST,
        "/api/trust-center/documents",
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "p13-tc-explicit",
            "documentId": doc_id,
            "version": 1,
            "publicTitle": "Should Not Publish",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{tc_explicit}");
    assert_eq!(tc_explicit["error"], "evidence_tombstoned");

    let (status, tc_latest) = send_json(
        &app,
        Method::POST,
        "/api/trust-center/documents",
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "p13-tc-latest",
            "documentId": doc_id,
            "publicTitle": "Should Not Publish Latest",
        })),
    )
    .await;
    assert!(
        status == StatusCode::CONFLICT || status == StatusCode::NOT_FOUND,
        "omitting version on tombstoned-only document must not publish: {status} {tc_latest}"
    );

    let (status, pin_err) = send_json(
        &app,
        Method::POST,
        &format!("/api/controls/{control_id}/document-pins"),
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "p13-pin-tomb",
            "expectedRevision": 1,
            "documentId": doc_id,
            "version": 1,
            "evidenceOn": "2026-01-12",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{pin_err}");
    assert_eq!(pin_err["error"], "evidence_tombstoned");
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn challenger_p2_1_tombstoned_legal_holds_and_dsr_erasure_validation() {
    let _job_guard = JOB_RUN_ONCE_GUARD.read().await;
    let pool = test_pool().await;
    let (_dir, _store, app) = build_signed_app(pool.clone());
    let workspace = access::random_token().unwrap();
    let operator = sign_in_as(&pool, &app, &workspace, "operator", Role::Operator, &[]).await;

    let tomb_bytes = format!("%PDF-1.7 p21 tombstoned target {workspace}").into_bytes();
    let tomb_doc = upload_document(
        &app,
        &workspace,
        "operator",
        &operator,
        "p21-doc-tomb",
        "TombTarget",
        "tomb.pdf",
        "application/pdf",
        &tomb_bytes,
    )
    .await;
    let live_doc = upload_document(
        &app,
        &workspace,
        "operator",
        &operator,
        "p21-doc-live",
        "LiveTarget",
        "live.pdf",
        "application/pdf",
        PDF_SECOND,
    )
    .await;

    let (status, dsr) = send_json(
        &app,
        Method::POST,
        "/api/data-subject-requests",
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "p21-dsr",
            "receivedOn": "2026-01-10",
            "intakeChannel": "email",
            "processingRole": "controller",
            "requesterType": "customer_user",
            "requestTypes": ["erasure"],
            "summary": "Erase document target",
            "ownerMemberId": "operator",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{dsr}");
    let dsr_id = dsr["request"]["id"].as_str().unwrap().to_owned();

    // Tombstone tomb_doc:v1 via DSR erasure.
    let (status, first_erase) = send_json(
        &app,
        Method::POST,
        &format!("/api/data-subject-requests/{dsr_id}/erasure/execute"),
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "p21-erase-1",
            "targets": [
                { "evidenceClass": "uploaded_documents", "recordId": format!("{tomb_doc}:v1") }
            ],
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{first_erase}");
    assert_eq!(first_erase["tombstones"].as_array().unwrap().len(), 1);

    // 1. Placing a legal hold on an already-tombstoned record returns 409 evidence_tombstoned.
    let (status, hold_tomb) = send_json(
        &app,
        Method::POST,
        "/api/retention/legal-holds",
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "p21-hold-tomb",
            "evidenceClass": "uploaded_documents",
            "recordId": format!("{tomb_doc}:v1"),
            "title": "Late hold",
            "reason": "Should fail on tombstoned record",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{hold_tomb}");
    assert_eq!(hold_tomb["error"], "evidence_tombstoned");

    // 2. Place a class-wide legal hold on uploaded_documents and retry DSR erasure on tomb_doc:v1:
    //    must still return 409 evidence_tombstoned both without and with retainedLegalBases!
    let (status, class_hold) = send_json(
        &app,
        Method::POST,
        "/api/retention/legal-holds",
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "p21-class-hold",
            "evidenceClass": "uploaded_documents",
            "title": "Class-wide hold",
            "reason": "Litigation freeze",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{class_hold}");

    let (status, erase_tomb_no_basis) = send_json(
        &app,
        Method::POST,
        &format!("/api/data-subject-requests/{dsr_id}/erasure/execute"),
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "p21-erase-tomb-2",
            "targets": [
                { "evidenceClass": "uploaded_documents", "recordId": format!("{tomb_doc}:v1") }
            ],
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{erase_tomb_no_basis}");
    assert_eq!(erase_tomb_no_basis["error"], "evidence_tombstoned");

    let (status, erase_tomb_with_basis) = send_json(
        &app,
        Method::POST,
        &format!("/api/data-subject-requests/{dsr_id}/erasure/execute"),
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "p21-erase-tomb-3",
            "targets": [
                { "evidenceClass": "uploaded_documents", "recordId": format!("{tomb_doc}:v1") }
            ],
            "retainedLegalBases": [
                {
                    "evidenceClass": "uploaded_documents",
                    "recordId": format!("{tomb_doc}:v1"),
                    "legalBasis": "GDPR Art. 17(3)(e) legal claim defense",
                }
            ],
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{erase_tomb_with_basis}");
    assert_eq!(erase_tomb_with_basis["error"], "evidence_tombstoned");

    // 3. DSR erasure rejects retainedLegalBases entries not present in targets with 400.
    let (status, stray_basis) = send_json(
        &app,
        Method::POST,
        &format!("/api/data-subject-requests/{dsr_id}/erasure/execute"),
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "p21-erase-stray-basis",
            "targets": [
                { "evidenceClass": "uploaded_documents", "recordId": format!("{live_doc}:v1") }
            ],
            "retainedLegalBases": [
                {
                    "evidenceClass": "uploaded_documents",
                    "recordId": "999999:v1",
                    "legalBasis": "Unmatched record legal basis",
                }
            ],
        })),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{stray_basis}");

    // 4. Release the class-wide hold so live_doc:v1 is unblocked, then verify an unblocked,
    //    non-tombstoned target explicitly passed in retainedLegalBases is retained (NOT deleted).
    let class_hold_id = class_hold["hold"]["id"].as_str().unwrap();
    let (status, rel_resp) = send_json(
        &app,
        Method::POST,
        &format!("/api/retention/legal-holds/{class_hold_id}/release"),
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "p21-release-1",
            "reason": "Hold lifted before statutory retention check",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{rel_resp}");

    let basis_text = "GDPR Art. 17(3)(b) statutory tax and accounting retention";
    let (status, statutory_retain) = send_json(
        &app,
        Method::POST,
        &format!("/api/data-subject-requests/{dsr_id}/erasure/execute"),
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "p21-erase-statutory-retain",
            "targets": [
                { "evidenceClass": "uploaded_documents", "recordId": format!("{live_doc}:v1") }
            ],
            "retainedLegalBases": [
                {
                    "evidenceClass": "uploaded_documents",
                    "recordId": format!("{live_doc}:v1"),
                    "legalBasis": basis_text,
                }
            ],
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{statutory_retain}");
    assert!(
        statutory_retain["tombstones"]
            .as_array()
            .unwrap()
            .is_empty(),
        "unblocked target with explicit legalBasis must not be tombstoned: {statutory_retain}"
    );
    let retained = statutory_retain["retainedItems"].as_array().unwrap();
    assert_eq!(retained.len(), 1, "{statutory_retain}");
    assert_eq!(retained[0]["recordId"], format!("{live_doc}:v1"));
    assert_eq!(retained[0]["holdBlockers"], json!([]));
    assert_eq!(retained[0]["legalBasis"], basis_text);

    let (status, _, live_dl) = raw_request(
        &app,
        Method::GET,
        &format!("/api/documents/{live_doc}/versions/1/download"),
        &operator,
        None,
        Vec::new(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(live_dl, PDF_SECOND);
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

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn retention_vs_concurrent_legal_hold_and_pin_never_destroys_held_record() {
    let _job_guard = JOB_RUN_ONCE_GUARD.read().await;
    let pool = test_pool().await;
    let (_dir, store, app) = build_signed_app(pool.clone());
    let workspace = access::random_token().unwrap();
    let operator = sign_in_as(&pool, &app, &workspace, "operator", Role::Operator, &[]).await;

    // Configure 1-day retention on uploaded_documents.
    let (status, resp) = send_json(
        &app,
        Method::PUT,
        "/api/retention/rules/uploaded_documents",
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "retentionDays": 1,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{resp}");

    // --- Sub-case A: Class-wide legal hold vs concurrent retention run via L2 advisory lock ---
    let doc_a_bytes = format!("%PDF-1.7 subcase-a {workspace}").into_bytes();
    let doc_a_digest = sha256_hex_bytes(&doc_a_bytes);
    let doc_a = upload_document(
        &app,
        &workspace,
        "operator",
        &operator,
        "w1-356-1-doc-a",
        "HeldDocA",
        "held-a.pdf",
        "application/pdf",
        &doc_a_bytes,
    )
    .await;
    sqlx::query(
        "UPDATE evidence_document_versions
         SET uploaded_at = '2025-01-01T00:00:00Z', retention_due_at = '2025-01-02T00:00:00Z'
         WHERE workspace_id = $1 AND document_id = $2",
    )
    .bind(&workspace)
    .bind(doc_a.parse::<i64>().unwrap())
    .execute(&pool)
    .await
    .unwrap();

    // Tx A holds L2 shared (same lock place_hold acquires) before inserting a class-wide hold.
    let mut tx_a = pool.begin().await.unwrap();
    let holder_pid_a: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *tx_a)
        .await
        .unwrap();
    sqlx::query("SELECT pg_advisory_xact_lock_shared(hashtextextended($1, 0))")
        .bind(format!(
            "evidence-retention-lifecycle:{workspace}:uploaded_documents"
        ))
        .execute(&mut *tx_a)
        .await
        .unwrap();

    let run_pool = pool.clone();
    let run_store = store.clone();
    let run_ws = workspace.clone();
    let run_task = tokio::spawn(async move {
        execute_retention_run(
            &run_pool,
            Some(&run_store),
            ExecuteRunParams {
                workspace_id: &run_ws,
                actor_member_id: "operator",
                trigger: DeletionTrigger::Manual,
                evidence_class: Some(EvidenceRetentionClass::UploadedDocuments),
                reason: Some("Concurrent hold race"),
                request_id: Some("w1-356-1-run-a"),
                request_digest: Some(&[1u8; 32]),
            },
        )
        .await
    });

    assert!(
        wait_for_pg_blocker(&pool, holder_pid_a, &run_task).await,
        "execute_retention_run must block on L2 exclusive while legal hold holds L2 shared"
    );

    let hold_a_id: i64 = sqlx::query_scalar(
        "INSERT INTO evidence_legal_holds
             (workspace_id, evidence_class, record_id, title, reason, placed_by_member_id, request_id)
         VALUES ($1, 'uploaded_documents', NULL, 'Concurrent Class Hold',
                 'Litigation freeze before deletion', 'operator', 'w1-356-1-hold-a')
         RETURNING id",
    )
    .bind(&workspace)
    .fetch_one(&mut *tx_a)
    .await
    .unwrap();
    tx_a.commit().await.unwrap();

    let outcome_a = run_task.await.unwrap().unwrap();
    assert_eq!(outcome_a.deleted_count, 0);
    assert_eq!(outcome_a.held_count, 1);
    assert!(
        store.read(&doc_a_digest).await.is_ok(),
        "held document blob must remain intact on disk"
    );

    // Symmetric direction: prove place_hold itself acquires L2 shared and waits while L2 exclusive
    // is held by an in-flight retention run.
    let mut tx_l2x = pool.begin().await.unwrap();
    let holder_pid_l2x: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *tx_l2x)
        .await
        .unwrap();
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1, 0))")
        .bind(format!(
            "evidence-retention-lifecycle:{workspace}:uploaded_documents"
        ))
        .execute(&mut *tx_l2x)
        .await
        .unwrap();

    let hold_app = app.clone();
    let hold_cookie = operator.clone();
    let hold_ws = workspace.clone();
    let place_hold_task = tokio::spawn(async move {
        send_json(
            &hold_app,
            Method::POST,
            "/api/retention/legal-holds",
            &hold_cookie,
            Some(json!({
                "workspaceId": hold_ws,
                "memberId": "operator",
                "requestId": "w1-356-1-hold-sym",
                "evidenceClass": "uploaded_documents",
                "title": "Symmetric L2 Hold",
                "reason": "Must serialize with retention L2 exclusive",
            })),
        )
        .await
    });

    assert!(
        wait_for_pg_blocker(&pool, holder_pid_l2x, &place_hold_task).await,
        "place_hold must acquire L2 shared and wait behind retention L2 exclusive"
    );
    tx_l2x.rollback().await.unwrap();
    let (status, hold_sym_resp) = place_hold_task.await.unwrap();
    assert_eq!(status, StatusCode::CREATED, "{hold_sym_resp}");

    // Release both class-wide holds so Sub-case B tests pin vs FOR UPDATE cleanly.
    for hid in [
        hold_a_id.to_string(),
        hold_sym_resp["hold"]["id"].as_str().unwrap().to_owned(),
    ] {
        let (status, rel) = send_json(
            &app,
            Method::POST,
            &format!("/api/retention/legal-holds/{hid}/release"),
            &operator,
            Some(json!({
                "workspaceId": workspace,
                "memberId": "operator",
                "requestId": format!("w1-356-1-rel-{hid}"),
                "reason": "Clear before pin sub-case",
            })),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{rel}");
    }

    // --- Sub-case B: Concurrent control pin vs retention run (FOR SHARE vs FOR UPDATE re-check) ---
    let ctrl_b = create_control(
        &app,
        &workspace,
        "operator",
        &operator,
        "w1-356-1-ctrl-b",
        "CC6.1 Concurrent Pin Control",
    )
    .await;
    let doc_b_bytes = format!("%PDF-1.7 subcase-b {workspace}").into_bytes();
    let doc_b_digest = sha256_hex_bytes(&doc_b_bytes);
    let doc_b = upload_document(
        &app,
        &workspace,
        "operator",
        &operator,
        "w1-356-1-doc-b",
        "PinnedDocB",
        "pinned-b.pdf",
        "application/pdf",
        &doc_b_bytes,
    )
    .await;
    let doc_b_id = doc_b.parse::<i64>().unwrap();
    // Mark doc_a non-due so Sub-case B isolates doc_b cleanly.
    sqlx::query(
        "UPDATE evidence_document_versions SET retention_due_at = NULL
         WHERE workspace_id = $1 AND document_id = $2",
    )
    .bind(&workspace)
    .bind(doc_a.parse::<i64>().unwrap())
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "UPDATE evidence_document_versions
         SET uploaded_at = '2025-01-01T00:00:00Z', retention_due_at = '2025-01-02T00:00:00Z'
         WHERE workspace_id = $1 AND document_id = $2",
    )
    .bind(&workspace)
    .bind(doc_b_id)
    .execute(&pool)
    .await
    .unwrap();

    // Tx B holds FOR SHARE on evidence_document_versions (matching document_pins::pin) while
    // inserting a new pin that has NOT committed yet when retention begins.
    let mut tx_b = pool.begin().await.unwrap();
    let holder_pid_b: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *tx_b)
        .await
        .unwrap();
    let content_digest_b: String = sqlx::query_scalar(
        "SELECT content_digest FROM evidence_document_versions
         WHERE workspace_id = $1 AND document_id = $2 AND version = 1
         FOR SHARE",
    )
    .bind(&workspace)
    .bind(doc_b_id)
    .fetch_one(&mut *tx_b)
    .await
    .unwrap();

    let run_pool_b = pool.clone();
    let run_store_b = store.clone();
    let run_ws_b = workspace.clone();
    let run_task_b = tokio::spawn(async move {
        execute_retention_run(
            &run_pool_b,
            Some(&run_store_b),
            ExecuteRunParams {
                workspace_id: &run_ws_b,
                actor_member_id: "operator",
                trigger: DeletionTrigger::Manual,
                evidence_class: Some(EvidenceRetentionClass::UploadedDocuments),
                reason: Some("Concurrent pin race"),
                request_id: Some("w1-356-1-run-b"),
                request_digest: Some(&[2u8; 32]),
            },
        )
        .await
    });

    assert!(
        wait_for_pg_blocker(&pool, holder_pid_b, &run_task_b).await,
        "delete_record_to_tombstone must block on FOR UPDATE while pin holds FOR SHARE"
    );

    sqlx::query(
        "INSERT INTO control_document_pins
             (workspace_id, control_id, control_revision, document_id, document_version,
              content_digest, evidence_on, pinned_by_member_id, request_id)
         VALUES ($1, $2, 1, $3, 1, $4, '2026-01-12', 'operator', 'w1-356-1-pin-b')",
    )
    .bind(&workspace)
    .bind(ctrl_b.parse::<i64>().unwrap())
    .bind(doc_b_id)
    .bind(&content_digest_b)
    .execute(&mut *tx_b)
    .await
    .unwrap();
    tx_b.commit().await.unwrap();

    let outcome_b = run_task_b.await.unwrap().unwrap();
    assert_eq!(
        outcome_b.deleted_count, 0,
        "post-FOR UPDATE blocker re-check must detect concurrent pin and never delete"
    );
    assert_eq!(outcome_b.held_count, 1);

    let tombstoned: Option<DateTime<Utc>> = sqlx::query_scalar(
        "SELECT tombstoned_at FROM evidence_document_versions
         WHERE workspace_id = $1 AND document_id = $2 AND version = 1",
    )
    .bind(&workspace)
    .bind(doc_b_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(tombstoned.is_none());
    assert!(
        store.read(&doc_b_digest).await.is_ok(),
        "concurrently pinned document blob must stay intact"
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn retention_run_vs_concurrent_rule_clear_never_deletes_unexpired_record() {
    let _job_guard = JOB_RUN_ONCE_GUARD.read().await;
    let pool = test_pool().await;
    let (_dir, store, app) = build_signed_app(pool.clone());
    let workspace = access::random_token().unwrap();
    let operator = sign_in_as(&pool, &app, &workspace, "operator", Role::Operator, &[]).await;

    let (status, resp) = send_json(
        &app,
        Method::PUT,
        "/api/retention/rules/uploaded_documents",
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "retentionDays": 30,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{resp}");

    let doc_bytes = format!("%PDF-1.7 rule-clear {workspace}").into_bytes();
    let doc_digest = sha256_hex_bytes(&doc_bytes);
    let doc_id = upload_document(
        &app,
        &workspace,
        "operator",
        &operator,
        "w1-356-2-doc",
        "RuleClearDoc",
        "rule-clear.pdf",
        "application/pdf",
        &doc_bytes,
    )
    .await;
    let doc_id_num = doc_id.parse::<i64>().unwrap();
    sqlx::query(
        "UPDATE evidence_document_versions
         SET uploaded_at = '2025-01-01T00:00:00Z', retention_due_at = '2025-01-02T00:00:00Z'
         WHERE workspace_id = $1 AND document_id = $2",
    )
    .bind(&workspace)
    .bind(doc_id_num)
    .execute(&pool)
    .await
    .unwrap();

    // Part 1: Tx A acquires L3 exclusive (simulating update_rule clearing retention_days = NULL).
    let mut tx_a = pool.begin().await.unwrap();
    let holder_pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *tx_a)
        .await
        .unwrap();
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1, 0))")
        .bind(format!(
            "evidence-retention-rule:{workspace}:uploaded_documents"
        ))
        .execute(&mut *tx_a)
        .await
        .unwrap();

    let run_pool = pool.clone();
    let run_store = store.clone();
    let run_ws = workspace.clone();
    let run_task = tokio::spawn(async move {
        execute_retention_run(
            &run_pool,
            Some(&run_store),
            ExecuteRunParams {
                workspace_id: &run_ws,
                actor_member_id: "operator",
                trigger: DeletionTrigger::Manual,
                evidence_class: Some(EvidenceRetentionClass::UploadedDocuments),
                reason: Some("Rule clear concurrency test"),
                request_id: Some("w1-356-2-run"),
                request_digest: Some(&[3u8; 32]),
            },
        )
        .await
    });

    assert!(
        wait_for_pg_blocker(&pool, holder_pid, &run_task).await,
        "execute_retention_run must wait on L3 shared while update_rule holds L3 exclusive"
    );

    sqlx::query(
        "UPDATE evidence_retention_rules
         SET retention_days = NULL
         WHERE workspace_id = $1 AND evidence_class = 'uploaded_documents'",
    )
    .bind(&workspace)
    .execute(&mut *tx_a)
    .await
    .unwrap();
    sqlx::query(
        "UPDATE evidence_document_versions
         SET retention_due_at = NULL
         WHERE workspace_id = $1 AND document_id = $2",
    )
    .bind(&workspace)
    .bind(doc_id_num)
    .execute(&mut *tx_a)
    .await
    .unwrap();
    tx_a.commit().await.unwrap();

    let outcome = run_task.await.unwrap().unwrap();
    assert_eq!(outcome.deleted_count, 0);
    assert_eq!(outcome.held_count, 0);
    assert!(store.read(&doc_digest).await.is_ok());

    // Part 2: Direct verify_due re-check under FOR UPDATE returns NoLongerDue both when
    // retention_due_at is NULL and when retention_due_at was extended into the future.
    {
        let mut tx = pool.begin().await.unwrap();
        let res = delete_record_to_tombstone(
            &mut tx,
            DeleteRecordParams {
                workspace_id: &workspace,
                evidence_class: EvidenceRetentionClass::UploadedDocuments,
                record_id: &format!("{doc_id}:v1"),
                actor_member_id: "operator",
                trigger: DeletionTrigger::Manual,
                reason: "Verify NULL due date skipped",
                dsr_request_id: None,
                verify_due: true,
                check_blockers: true,
            },
        )
        .await
        .unwrap();
        assert!(matches!(res, DeleteRecordOutcome::NoLongerDue), "{res:?}");
        tx.commit().await.unwrap();
    }

    sqlx::query(
        "UPDATE evidence_document_versions
         SET retention_due_at = statement_timestamp() + interval '10 days'
         WHERE workspace_id = $1 AND document_id = $2",
    )
    .bind(&workspace)
    .bind(doc_id_num)
    .execute(&pool)
    .await
    .unwrap();
    {
        let mut tx = pool.begin().await.unwrap();
        let res = delete_record_to_tombstone(
            &mut tx,
            DeleteRecordParams {
                workspace_id: &workspace,
                evidence_class: EvidenceRetentionClass::UploadedDocuments,
                record_id: &format!("{doc_id}:v1"),
                actor_member_id: "operator",
                trigger: DeletionTrigger::Manual,
                reason: "Verify future due date skipped",
                dsr_request_id: None,
                verify_due: true,
                check_blockers: true,
            },
        )
        .await
        .unwrap();
        assert!(matches!(res, DeleteRecordOutcome::NoLongerDue), "{res:?}");
        tx.commit().await.unwrap();
    }
    assert!(store.read(&doc_digest).await.is_ok());
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn cleanup_unreferenced_blobs_waits_for_uncommitted_github_store_write() {
    use std::num::NonZeroU64;

    let _job_guard = JOB_RUN_ONCE_GUARD.read().await;
    let pool = test_pool().await;
    let dir = TempDir::new().unwrap();
    let store = EvidenceStore::create(dir.path().join("evidence")).unwrap();
    let ws_a = access::random_token().unwrap();
    let ws_b = access::random_token().unwrap();
    sqlx::query("INSERT INTO workspaces (id) VALUES ($1), ($2)")
        .bind(&ws_a)
        .bind(&ws_b)
        .execute(&pool)
        .await
        .unwrap();

    let repo = crate::github_transport::Repository {
        owner: "acme",
        name: "shared-pr-blob",
    };
    let pr_number = NonZeroU64::new(404).unwrap();

    // Workspace A captures the deterministic PR and commits.
    let check_a_id = {
        let mut tx = pool.begin().await.unwrap();
        let stored = crate::github_store::store_capture(
            &mut tx,
            Some(&store),
            &ws_a,
            &repo,
            pr_number,
            deterministic_github_capture(),
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
        stored.check_id
    };
    let digest: String = sqlx::query_scalar(
        "SELECT artifact_digest FROM github_change_captures
         WHERE workspace_id = $1 AND check_id = $2",
    )
    .bind(&ws_a)
    .bind(&check_a_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(store.read(&digest).await.is_ok());

    // Workspace A tombstones its check, capturing candidate_digests = [digest] (before cleanup).
    let candidate_digests = {
        let mut tx = pool.begin().await.unwrap();
        let outcome = match delete_record_to_tombstone(
            &mut tx,
            DeleteRecordParams {
                workspace_id: &ws_a,
                evidence_class: EvidenceRetentionClass::ConnectorReceipts,
                record_id: &check_a_id,
                actor_member_id: "operator",
                trigger: DeletionTrigger::Manual,
                reason: "Tombstone workspace A capture",
                dsr_request_id: None,
                verify_due: false,
                check_blockers: false,
            },
        )
        .await
        .unwrap()
        {
            DeleteRecordOutcome::Deleted(outcome) => outcome,
            other => panic!("expected Deleted, got {other:?}"),
        };
        tx.commit().await.unwrap();
        outcome.candidate_digests
    };
    assert!(
        candidate_digests.contains(&digest),
        "expected tombstoned GitHub capture digest in candidates: {candidate_digests:?}"
    );

    // Workspace B writes the identical PR payload in an open, uncommitted transaction.
    let mut tx_b = pool.begin().await.unwrap();
    let holder_pid_b: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *tx_b)
        .await
        .unwrap();
    let stored_b = crate::github_store::store_capture(
        &mut tx_b,
        Some(&store),
        &ws_b,
        &repo,
        pr_number,
        deterministic_github_capture(),
    )
    .await
    .unwrap();
    let digest_b: String = sqlx::query_scalar(
        "SELECT artifact_digest FROM github_change_captures
         WHERE workspace_id = $1 AND check_id = $2",
    )
    .bind(&ws_b)
    .bind(&stored_b.check_id)
    .fetch_one(&mut *tx_b)
    .await
    .unwrap();
    assert_eq!(digest_b, digest);

    // Spawn cleanup_unreferenced_blobs while tx_b is still uncommitted.
    let cleanup_pool = pool.clone();
    let cleanup_store = store.clone();
    let cleanup_digests = candidate_digests.clone();
    let cleanup_task = tokio::spawn(async move {
        cleanup_unreferenced_blobs(&cleanup_pool, Some(&cleanup_store), &cleanup_digests).await;
    });

    assert!(
        wait_for_pg_blocker(&pool, holder_pid_b, &cleanup_task).await,
        "cleanup_unreferenced_blobs must block on L5 exclusive until github_store's L5 shared lock commits"
    );

    // Commit Workspace B's capture, then wait for cleanup to complete.
    tx_b.commit().await.unwrap();
    cleanup_task.await.unwrap();

    // Blob MUST survive for Workspace B's committed capture!
    assert!(
        store.read(&digest).await.is_ok(),
        "blob referenced by Workspace B's committed GitHub capture must NOT be unlinked"
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn tombstoned_checks_keep_readiness_needs_attention_and_my_work_healthy() {
    use std::num::NonZeroU64;

    let _job_guard = JOB_RUN_ONCE_GUARD.read().await;
    let pool = test_pool().await;
    let (_dir, _store, app) = build_signed_app(pool.clone());
    let workspace = access::random_token().unwrap();
    let operator = sign_in_as(&pool, &app, &workspace, "operator", Role::Operator, &[]).await;
    let approver = sign_in_as(&pool, &app, &workspace, "approver", Role::Operator, &[]).await;
    let owner = sign_in_as(&pool, &app, &workspace, "owner", Role::Operator, &[]).await;

    let create_failed_pr = |pr_num: u64, repo_name: &'static str| {
        let pool = pool.clone();
        let workspace = workspace.clone();
        async move {
            let snapshot = serde_json::from_value(json!({
                "authorId": 1,
                "mergedAt": "2025-01-01T12:00:00Z",
                "headSha": "abcdabcdabcdabcdabcdabcdabcdabcdabcdabcd",
                "reviewsComplete": true,
                "dismissalHistoryComplete": true,
                "reviews": [],
                "dismissals": []
            }))
            .unwrap();
            let mut tx = pool.begin().await.unwrap();
            let captured = crate::github_store::store_capture(
                &mut tx,
                None,
                &workspace,
                &crate::github_transport::Repository {
                    owner: "acme",
                    name: repo_name,
                },
                NonZeroU64::new(pr_num).unwrap(),
                crate::github_transport::Capture {
                    repository_id: Some(NonZeroU64::new(700 + pr_num).unwrap()),
                    snapshot,
                    review_failure: None,
                    dismissal_failure: None,
                },
            )
            .await
            .unwrap();
            assert_eq!(captured.outcome, crate::github_approval::Outcome::Failed);
            tx.commit().await.unwrap();
            captured.check_id
        }
    };

    let chk_pending = create_failed_pr(101, "app-pending").await;
    let chk_expired = create_failed_pr(102, "app-expired").await;
    let chk_failed = create_failed_pr(103, "app-failed").await;

    let pending_digest = fetch_check_revision_digest(&app, &operator, &chk_pending).await;
    let expired_digest = fetch_check_revision_digest(&app, &operator, &chk_expired).await;
    let expires_future = (Utc::now() + chrono::Duration::days(1)).to_rfc3339();

    let (status, prop_pending) = send_json(
        &app,
        Method::POST,
        &format!("/api/checks/{chk_pending}/exceptions"),
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "w1-356-4-prop-pending",
            "evidenceRevisionDigest": pending_digest,
            "ownerMemberId": "owner",
            "reasonCode": "RESIDUAL_RISK_WITHIN_APPETITE",
            "reason": "Pending exception on failed check",
            "expiresAt": expires_future,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{prop_pending}");

    let (status, prop_expired) = send_json(
        &app,
        Method::POST,
        &format!("/api/checks/{chk_expired}/exceptions"),
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "w1-356-4-prop-expired",
            "evidenceRevisionDigest": expired_digest,
            "ownerMemberId": "owner",
            "reasonCode": "RESIDUAL_RISK_WITHIN_APPETITE",
            "reason": "Approved exception soon to expire",
            "expiresAt": expires_future,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{prop_expired}");
    let expired_id = prop_expired["exception"]["id"].as_str().unwrap().to_owned();

    let (status, approved) = send_json(
        &app,
        Method::POST,
        &format!("/api/checks/{chk_expired}/exceptions/{expired_id}/decision"),
        &approver,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "approver",
            "requestId": "w1-356-4-approve-expired",
            "evidenceRevisionDigest": expired_digest,
            "decision": "approved",
            "reason": "Approve temporary exception",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{approved}");

    // Backdate approved exception expiry so it appears in expired exceptions.
    sqlx::query(
        "UPDATE check_exception_proposals
         SET proposed_at = statement_timestamp() - interval '2 days',
             expires_at = statement_timestamp() - interval '1 day'
         WHERE workspace_id = $1 AND check_id = $2",
    )
    .bind(&workspace)
    .bind(&chk_expired)
    .execute(&pool)
    .await
    .unwrap();

    // Verify all 3 checks/exceptions show up BEFORE tombstoning across readiness (open & closed),
    // needs-attention, and my-work (operator failed check, owner expired exception, approver
    // pending exception).
    let (status, exc_open_before) = send_json(
        &app,
        Method::GET,
        "/api/workspace/readiness/exceptions?scope=open",
        &operator,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{exc_open_before}");
    assert!(exc_open_before.to_string().contains(&chk_pending));
    assert_eq!(exc_open_before["counts"]["pending"], 1);
    assert_eq!(exc_open_before["counts"]["expired"], 1);

    let (status, exc_closed_before) = send_json(
        &app,
        Method::GET,
        "/api/workspace/readiness/exceptions?scope=closed",
        &operator,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{exc_closed_before}");
    assert!(exc_closed_before.to_string().contains(&chk_expired));

    let (status, attn_before) = send_json(
        &app,
        Method::GET,
        "/api/workspace/readiness/needs-attention",
        &operator,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{attn_before}");
    assert!(attn_before.to_string().contains(&chk_expired));

    let (status, work_op_before) =
        send_json(&app, Method::GET, "/api/my-work", &operator, None).await;
    assert_eq!(status, StatusCode::OK, "{work_op_before}");
    assert!(work_op_before.to_string().contains(&chk_failed));

    let (status, work_owner_before) =
        send_json(&app, Method::GET, "/api/my-work", &owner, None).await;
    assert_eq!(status, StatusCode::OK, "{work_owner_before}");
    assert!(work_owner_before.to_string().contains(&chk_expired));

    let (status, work_approver_before) =
        send_json(&app, Method::GET, "/api/my-work", &approver, None).await;
    assert_eq!(status, StatusCode::OK, "{work_approver_before}");
    assert!(work_approver_before.to_string().contains(&chk_pending));

    // Tombstone all 3 checks via retention run.
    let (status, rule) = send_json(
        &app,
        Method::PUT,
        "/api/retention/rules/connector_receipts",
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "retentionDays": 1,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{rule}");

    sqlx::query(
        "UPDATE checks
         SET checked_at = '2025-01-01T00:00:00Z', retention_due_at = '2025-01-02T00:00:00Z'
         WHERE workspace_id = $1",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();

    let (status, run) = send_json(
        &app,
        Method::POST,
        "/api/retention/run",
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "w1-356-4-run",
            "evidenceClass": "connector_receipts",
            "reason": "Tombstone failed checks",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{run}");
    assert_eq!(run["deletedCount"], 3, "{run}");

    // Every readiness / needs-attention / my-work endpoint must stay 200 OK with zero tombstoned
    // checks resurrected and zero residual readiness counts.
    for (cookie, path) in [
        (&operator, "/api/workspace/readiness/exceptions?scope=open"),
        (
            &operator,
            "/api/workspace/readiness/exceptions?scope=closed",
        ),
        (&operator, "/api/workspace/readiness/needs-attention"),
        (&operator, "/api/my-work"),
        (&owner, "/api/my-work"),
        (&approver, "/api/my-work"),
    ] {
        let (status, body) = send_json(&app, Method::GET, path, cookie, None).await;
        assert_eq!(status, StatusCode::OK, "{path}: {body}");
        let serialized = body.to_string();
        for tombstoned_id in [&chk_pending, &chk_expired, &chk_failed] {
            assert!(
                !serialized.contains(tombstoned_id),
                "{path} leaked tombstoned check {tombstoned_id}: {body}"
            );
        }
        if path.starts_with("/api/workspace/readiness/exceptions") {
            assert_eq!(body["counts"]["pending"], 0, "{path}: {body}");
            assert_eq!(body["counts"]["expired"], 0, "{path}: {body}");
        }
    }
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn tombstoned_member_and_check_scrub_companion_pii_and_drafts() {
    let _job_guard = JOB_RUN_ONCE_GUARD.read().await;
    let pool = test_pool().await;
    let (_dir, _store, app) = build_signed_app(pool.clone());
    let workspace = access::random_token().unwrap();
    let operator = sign_in_as(&pool, &app, &workspace, "operator", Role::Operator, &[]).await;

    // --- Part 1: Member tombstoning scrubs workspace_member_requests PII while keeping replay ---
    let add_payload = json!({
        "workspaceId": workspace,
        "memberId": "operator",
        "newMemberId": "erased-person",
        "displayName": "Secret Person Name",
        "contactEmail": "secret.person@example.test",
        "role": "participant",
        "requestId": "w1-356-5-add-member",
    });
    let (status, added) = send_json(
        &app,
        Method::POST,
        "/api/members",
        &operator,
        Some(add_payload.clone()),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{added}");

    let (status, deact) = send_json(
        &app,
        Method::POST,
        "/api/members/erased-person/deactivate",
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "w1-356-5-deactivate",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{deact}");

    let (status, dsr) = send_json(
        &app,
        Method::POST,
        "/api/data-subject-requests",
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "w1-356-5-dsr",
            "receivedOn": "2026-01-10",
            "intakeChannel": "email",
            "processingRole": "controller",
            "requesterType": "employee",
            "requestTypes": ["erasure"],
            "summary": "Erase former employee",
            "ownerMemberId": "operator",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{dsr}");
    let dsr_id = dsr["request"]["id"].as_str().unwrap().to_owned();

    let (status, erased) = send_json(
        &app,
        Method::POST,
        &format!("/api/data-subject-requests/{dsr_id}/erasure/execute"),
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "w1-356-5-erase",
            "targets": [
                { "evidenceClass": "people_records", "recordId": "member:erased-person" }
            ],
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{erased}");
    assert_eq!(erased["tombstones"].as_array().unwrap().len(), 1);

    let stored_req: Value = sqlx::query_scalar(
        "SELECT request FROM workspace_member_requests
         WHERE workspace_id = $1 AND actor_member_id = 'operator'
           AND request_id = 'w1-356-5-add-member'",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    let stored_text = stored_req.to_string();
    assert!(!stored_text.contains("Secret Person Name"), "{stored_req}");
    assert!(
        !stored_text.contains("secret.person@example.test"),
        "{stored_req}"
    );
    assert_eq!(stored_req["redacted"], json!(true), "{stored_req}");
    assert!(
        stored_req["request_digest"]
            .as_str()
            .is_some_and(|d| d.starts_with("sha256:")),
        "{stored_req}"
    );

    // Exact replay succeeds; modified replay with same requestId returns 409 request_id_reused.
    let (status, replay_ok) = send_json(
        &app,
        Method::POST,
        "/api/members",
        &operator,
        Some(add_payload.clone()),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{replay_ok}");

    let mut modified_payload = add_payload;
    modified_payload["displayName"] = json!("Tampered Name");
    let (status, replay_conflict) = send_json(
        &app,
        Method::POST,
        "/api/members",
        &operator,
        Some(modified_payload),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{replay_conflict}");
    assert_eq!(replay_conflict["error"], "request_id_reused");

    // --- Part 2: Check tombstoning deletes check_drafts and check_draft_events ---
    insert_check_with_observation(
        &pool,
        &workspace,
        "chk-356-5-draft",
        "2025-01-01T00:00:00Z",
        "Draft check observation",
    )
    .await;
    let rev_digest = fetch_check_revision_digest(&app, &operator, "chk-356-5-draft").await;
    let draft_id: i64 = sqlx::query_scalar(
        "INSERT INTO check_drafts
             (workspace_id, check_id, requested_by_member_id, request_id, request_digest,
              evidence_revision_digest, model, prompt_version, sources, citations)
         VALUES ($1, 'chk-356-5-draft', 'operator', 'w1-356-5-draft-req', $2,
                 $3, 'synthetic-model', 'v1', '[]'::jsonb, '[]'::jsonb)
         RETURNING id",
    )
    .bind(&workspace)
    .bind(vec![1u8; 32])
    .bind(&rev_digest)
    .fetch_one(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO check_draft_events
             (workspace_id, check_id, draft_id, version, action, text, actor_member_id,
              request_id, request_digest)
         VALUES ($1, 'chk-356-5-draft', $2, 1, 'generated',
                 'CONFIDENTIAL_DRAFT_EXCERPT_XYZ', 'operator', 'w1-356-5-draft-ev', $3)",
    )
    .bind(&workspace)
    .bind(draft_id)
    .bind(vec![2u8; 32])
    .execute(&pool)
    .await
    .unwrap();

    let (status, rule) = send_json(
        &app,
        Method::PUT,
        "/api/retention/rules/connector_receipts",
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "retentionDays": 1,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{rule}");

    let (status, run) = send_json(
        &app,
        Method::POST,
        "/api/retention/run",
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "w1-356-5-run",
            "evidenceClass": "connector_receipts",
            "reason": "Scrub check drafts on tombstone",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{run}");
    assert_eq!(run["deletedCount"], 1, "{run}");

    let (drafts_left, events_left): (i64, i64) = sqlx::query_as(
        "SELECT
             (SELECT count(*) FROM check_drafts WHERE workspace_id = $1 AND check_id = 'chk-356-5-draft'),
             (SELECT count(*) FROM check_draft_events WHERE workspace_id = $1 AND check_id = 'chk-356-5-draft')",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!((drafts_left, events_left), (0, 0));
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn text_redaction_two_phase_validates_mime_tombstone_and_unchanged() {
    let _job_guard = JOB_RUN_ONCE_GUARD.read().await;
    let pool = test_pool().await;
    let (_dir, _store, app) = build_signed_app(pool.clone());
    let workspace = access::random_token().unwrap();
    let operator = sign_in_as(&pool, &app, &workspace, "operator", Role::Operator, &[]).await;

    let txt_doc = upload_document(
        &app,
        &workspace,
        "operator",
        &operator,
        "w1-356-6-txt",
        "PlainTextLog",
        "audit.txt",
        "text/plain",
        b"User Alice@Example.com ran export\n",
    )
    .await;
    let pdf_doc = upload_document(
        &app,
        &workspace,
        "operator",
        &operator,
        "w1-356-6-pdf",
        "BinaryPdf",
        "binary.pdf",
        "application/pdf",
        PDF_ORIGINAL,
    )
    .await;

    // Non-text MIME rejected with 415.
    let (status, wrong_mime) = send_json(
        &app,
        Method::POST,
        &format!("/api/documents/{pdf_doc}/versions/1/redactions/text"),
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "w1-356-6-pdf-red",
            "redactedFields": ["email"],
            "redactTerms": ["SENTINEL"],
            "reason": "Should fail on PDF",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::UNSUPPORTED_MEDIA_TYPE, "{wrong_mime}");

    // Unchanged term rejected with 409 redaction_unchanged.
    let (status, unchanged) = send_json(
        &app,
        Method::POST,
        &format!("/api/documents/{txt_doc}/versions/1/redactions/text"),
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "w1-356-6-unchanged",
            "redactedFields": ["email"],
            "redactTerms": ["absent-term"],
            "reason": "Term missing",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{unchanged}");
    assert_eq!(unchanged["error"], "redaction_unchanged");

    // Valid text/plain redaction succeeds via two-phase spawn_blocking Aho-Corasick.
    let (status, created) = send_json(
        &app,
        Method::POST,
        &format!("/api/documents/{txt_doc}/versions/1/redactions/text"),
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "w1-356-6-ok",
            "redactedFields": ["email"],
            "redactTerms": ["alice@example.com"],
            "reason": "Mask email address",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let red_id = created["redaction"]["id"].as_str().unwrap();

    let (status, _, dl_bytes) = raw_request(
        &app,
        Method::GET,
        &format!("/api/documents/{txt_doc}/versions/1/redactions/{red_id}/download"),
        &operator,
        None,
        Vec::new(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(dl_bytes, b"User [REDACTED] ran export\n");

    // Tombstone txt_doc, then verify redaction returns 409 evidence_tombstoned.
    let (status, _) = send_json(
        &app,
        Method::PUT,
        "/api/retention/rules/uploaded_documents",
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "retentionDays": 1,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    sqlx::query(
        "UPDATE evidence_document_versions
         SET uploaded_at = '2025-01-01T00:00:00Z', retention_due_at = '2025-01-02T00:00:00Z'
         WHERE workspace_id = $1 AND document_id = $2",
    )
    .bind(&workspace)
    .bind(txt_doc.parse::<i64>().unwrap())
    .execute(&pool)
    .await
    .unwrap();
    let (status, _) = send_json(
        &app,
        Method::POST,
        "/api/retention/run",
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "w1-356-6-run",
            "evidenceClass": "uploaded_documents",
            "reason": "Tombstone text doc",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let (status, tomb_err) = send_json(
        &app,
        Method::POST,
        &format!("/api/documents/{txt_doc}/versions/1/redactions/text"),
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "w1-356-6-after-tomb",
            "redactedFields": ["email"],
            "redactTerms": ["alice@example.com"],
            "reason": "Too late",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{tomb_err}");
    assert_eq!(tomb_err["error"], "evidence_tombstoned");
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn ended_or_removed_engagement_never_fails_open_via_review_grants() {
    let _job_guard = JOB_RUN_ONCE_GUARD.read().await;
    let pool = test_pool().await;
    let (_dir, _store, app) = build_signed_app(pool.clone());
    let workspace = access::random_token().unwrap();
    let operator = sign_in_as(&pool, &app, &workspace, "operator", Role::Operator, &[]).await;
    let auditor = sign_in_as(&pool, &app, &workspace, "auditor", Role::Reviewer, &[]).await;

    let all_checks = [
        "chk-356-7-standalone",
        "chk-356-7-revoked",
        "chk-356-7-completed",
        "chk-356-7-expired-restr",
        "chk-356-7-expired-plain",
        "chk-356-7-removed",
        "chk-356-7-draft",
        "chk-356-7-overlap",
    ];
    for id in all_checks {
        insert_check_with_observation(
            &pool,
            &workspace,
            id,
            "2026-01-12T00:00:00Z",
            &format!("Detail for {id}"),
        )
        .await;
    }

    // Grant review_grants on every check EXCEPT chk-356-7-draft (unreleased draft without grant).
    // chk-356-7-standalone is NOT in any engagement so auditor's session stays active throughout.
    for id in all_checks {
        if id == "chk-356-7-draft" {
            continue;
        }
        sqlx::query(
            "INSERT INTO review_grants (workspace_id, member_id, check_id)
             VALUES ($1, 'auditor', $2)",
        )
        .bind(&workspace)
        .bind(id)
        .execute(&pool)
        .await
        .unwrap();
    }

    let create_eng = |req_id: &str, title: &str, check_id: &str, digest: &str| {
        let app = app.clone();
        let workspace = workspace.clone();
        let operator = operator.clone();
        let req_id = req_id.to_owned();
        let title = title.to_owned();
        let check_id = check_id.to_owned();
        let digest = digest.to_owned();
        async move {
            let (status, eng) = send_json(
                &app,
                Method::POST,
                "/api/audit-engagements",
                &operator,
                Some(json!({
                    "workspaceId": workspace,
                    "memberId": "operator",
                    "requestId": req_id,
                    "title": title,
                    "periodFrom": "2026-01-01",
                    "periodUntil": "2026-01-31",
                    "accessStartsOn": "2026-01-01",
                    "accessEndsOn": "2999-12-31",
                    "reviewerMemberId": "auditor",
                    "selections": [{
                        "kind": "check",
                        "checkId": check_id,
                        "evidenceRevisionDigest": digest,
                    }],
                })),
            )
            .await;
            assert_eq!(status, StatusCode::CREATED, "{eng}");
            eng["id"].as_str().unwrap().to_owned()
        }
    };

    let restrict = |eng_id: &str| {
        let app = app.clone();
        let workspace = workspace.clone();
        let operator = operator.clone();
        let eng_id = eng_id.to_owned();
        async move {
            let (status, resp) = send_json(
                &app,
                Method::PUT,
                &format!("/api/audit-engagements/{eng_id}/export-restrictions"),
                &operator,
                Some(json!({
                    "workspaceId": workspace,
                    "memberId": "operator",
                    "restrictedExportClasses": ["check_receipts"],
                    "reason": "Restrict check receipts",
                })),
            )
            .await;
            assert_eq!(status, StatusCode::OK, "{resp}");
        }
    };

    let d_revoked = fetch_check_revision_digest(&app, &operator, "chk-356-7-revoked").await;
    let d_completed = fetch_check_revision_digest(&app, &operator, "chk-356-7-completed").await;
    let d_exp_restr = fetch_check_revision_digest(&app, &operator, "chk-356-7-expired-restr").await;
    let d_exp_plain = fetch_check_revision_digest(&app, &operator, "chk-356-7-expired-plain").await;
    let d_removed = fetch_check_revision_digest(&app, &operator, "chk-356-7-removed").await;
    let d_draft = fetch_check_revision_digest(&app, &operator, "chk-356-7-draft").await;
    let d_overlap = fetch_check_revision_digest(&app, &operator, "chk-356-7-overlap").await;

    // 1. Revoked engagement
    let eng_revoked = create_eng("w1-7-rev", "Revoked Eng", "chk-356-7-revoked", &d_revoked).await;
    restrict(&eng_revoked).await;
    release_engagement(&app, &workspace, "operator", &operator, &eng_revoked).await;
    let (status, _) = send_json(
        &app,
        Method::POST,
        &format!("/api/audit-engagements/{eng_revoked}/revoke"),
        &operator,
        Some(json!({ "workspaceId": workspace, "memberId": "operator" })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // 2. Completed engagement
    let eng_completed = create_eng(
        "w1-7-comp",
        "Completed Eng",
        "chk-356-7-completed",
        &d_completed,
    )
    .await;
    restrict(&eng_completed).await;
    release_engagement(&app, &workspace, "operator", &operator, &eng_completed).await;
    complete_engagement(&app, &workspace, "operator", &operator, &eng_completed).await;

    // 3. Expired engagement (restricted) — review_grants still exists in DB!
    let eng_exp_restr = create_eng(
        "w1-7-exp-r",
        "Expired Restricted Eng",
        "chk-356-7-expired-restr",
        &d_exp_restr,
    )
    .await;
    restrict(&eng_exp_restr).await;
    release_engagement(&app, &workspace, "operator", &operator, &eng_exp_restr).await;
    sqlx::query(
        "UPDATE audit_engagements
         SET access_ends_on = (now() AT TIME ZONE 'UTC')::date - 1
         WHERE workspace_id = $1 AND id = $2",
    )
    .bind(&workspace)
    .bind(&eng_exp_restr)
    .execute(&pool)
    .await
    .unwrap();

    // 4. Expired engagement (unrestricted) — review_grants still exists in DB!
    let eng_exp_plain = create_eng(
        "w1-7-exp-p",
        "Expired Plain Eng",
        "chk-356-7-expired-plain",
        &d_exp_plain,
    )
    .await;
    release_engagement(&app, &workspace, "operator", &operator, &eng_exp_plain).await;
    sqlx::query(
        "UPDATE audit_engagements
         SET access_ends_on = (now() AT TIME ZONE 'UTC')::date - 1
         WHERE workspace_id = $1 AND id = $2",
    )
    .bind(&workspace)
    .bind(&eng_exp_plain)
    .execute(&pool)
    .await
    .unwrap();

    // 5. Removed reviewer
    let eng_removed = create_eng("w1-7-rem", "Removed Eng", "chk-356-7-removed", &d_removed).await;
    restrict(&eng_removed).await;
    release_engagement(&app, &workspace, "operator", &operator, &eng_removed).await;
    let (status, rem_resp) = send_json(
        &app,
        Method::POST,
        &format!("/api/audit-engagements/{eng_removed}/reviewers/auditor/remove"),
        &operator,
        Some(json!({ "workspaceId": workspace, "memberId": "operator" })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{rem_resp}");

    // 6. Unreleased draft engagement (restricted) — must return 404 (NEVER leak via 403!)
    let eng_draft = create_eng("w1-7-draft", "Draft Eng", "chk-356-7-draft", &d_draft).await;
    restrict(&eng_draft).await;

    // 7. Overlapping engagements: one restricted + revoked, one open + unrestricted -> stays 200!
    let eng_ov_end = create_eng(
        "w1-7-ov-end",
        "Overlap Ended",
        "chk-356-7-overlap",
        &d_overlap,
    )
    .await;
    restrict(&eng_ov_end).await;
    release_engagement(&app, &workspace, "operator", &operator, &eng_ov_end).await;
    let eng_ov_open = create_eng(
        "w1-7-ov-open",
        "Overlap Open",
        "chk-356-7-overlap",
        &d_overlap,
    )
    .await;
    release_engagement(&app, &workspace, "operator", &operator, &eng_ov_open).await;
    let (status, _) = send_json(
        &app,
        Method::POST,
        &format!("/api/audit-engagements/{eng_ov_end}/revoke"),
        &operator,
        Some(json!({ "workspaceId": workspace, "memberId": "operator" })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // Layer 2 verification: orphaned review_grants were deleted on revoke/complete/remove while
    // standalone and overlapping-open grants survived.
    let remaining_grants: Vec<String> = sqlx::query_scalar(
        "SELECT check_id FROM review_grants
         WHERE workspace_id = $1 AND member_id = 'auditor'
         ORDER BY check_id",
    )
    .bind(&workspace)
    .fetch_all(&pool)
    .await
    .unwrap();
    assert!(!remaining_grants.contains(&"chk-356-7-revoked".to_owned()));
    assert!(!remaining_grants.contains(&"chk-356-7-completed".to_owned()));
    assert!(!remaining_grants.contains(&"chk-356-7-removed".to_owned()));
    assert!(remaining_grants.contains(&"chk-356-7-standalone".to_owned()));
    assert!(remaining_grants.contains(&"chk-356-7-overlap".to_owned()));

    // Direct check read, export, and review routes fail closed for every ended/removed engagement.
    for (id, expected_statuses) in [
        ("chk-356-7-revoked", vec![StatusCode::NOT_FOUND]),
        ("chk-356-7-completed", vec![StatusCode::NOT_FOUND]),
        ("chk-356-7-removed", vec![StatusCode::NOT_FOUND]),
        ("chk-356-7-expired-restr", vec![StatusCode::FORBIDDEN]),
        ("chk-356-7-expired-plain", vec![StatusCode::NOT_FOUND]),
        ("chk-356-7-draft", vec![StatusCode::NOT_FOUND]),
    ] {
        let (st_get, body_get) = send_json(
            &app,
            Method::GET,
            &format!("/api/checks/{id}"),
            &auditor,
            None,
        )
        .await;
        assert!(
            expected_statuses.contains(&st_get),
            "GET /api/checks/{id} returned {st_get} {body_get}, expected {expected_statuses:?}"
        );
        let (st_exp, body_exp) = send_json(
            &app,
            Method::POST,
            &format!("/api/checks/{id}/export"),
            &auditor,
            Some(json!({ "workspaceId": workspace })),
        )
        .await;
        assert!(
            expected_statuses.contains(&st_exp),
            "POST /api/checks/{id}/export returned {st_exp} {body_exp}, expected {expected_statuses:?}"
        );
        let (st_rev, body_rev) = send_json(
            &app,
            Method::GET,
            &format!("/api/checks/{id}/review"),
            &auditor,
            None,
        )
        .await;
        assert!(
            expected_statuses.contains(&st_rev),
            "GET /api/checks/{id}/review returned {st_rev} {body_rev}, expected {expected_statuses:?}"
        );
    }

    // Standalone and overlapping open unrestricted checks remain accessible (200 OK).
    for id in ["chk-356-7-standalone", "chk-356-7-overlap"] {
        let (st_get, body_get) = send_json(
            &app,
            Method::GET,
            &format!("/api/checks/{id}"),
            &auditor,
            None,
        )
        .await;
        assert_eq!(st_get, StatusCode::OK, "GET /api/checks/{id}: {body_get}");
    }

    // GET /api/check-summaries and GET /api/overview include ONLY standalone & overlap checks.
    let (status, summaries) =
        send_json(&app, Method::GET, "/api/check-summaries", &auditor, None).await;
    assert_eq!(status, StatusCode::OK, "{summaries}");
    let summary_ids: BTreeSet<&str> = summaries["checks"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|c| c["id"].as_str())
        .collect();
    assert_eq!(
        summary_ids,
        BTreeSet::from(["chk-356-7-overlap", "chk-356-7-standalone"]),
        "{summaries}"
    );

    let (status, overview_resp) =
        send_json(&app, Method::GET, "/api/overview", &auditor, None).await;
    assert_eq!(status, StatusCode::OK, "{overview_resp}");
    assert_eq!(overview_resp["total"], 2, "{overview_resp}");
    let recent_ids: BTreeSet<&str> = overview_resp["recentChecks"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|c| c["id"].as_str())
        .collect();
    assert_eq!(
        recent_ids,
        BTreeSet::from(["chk-356-7-overlap", "chk-356-7-standalone"]),
        "{overview_resp}"
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn recapturing_tombstoned_github_pr_succeeds_without_resurrecting_payload() {
    use std::num::NonZeroU64;

    let _job_guard = JOB_RUN_ONCE_GUARD.read().await;
    let pool = test_pool().await;
    let (_dir, store, app) = build_signed_app(pool.clone());
    let workspace = access::random_token().unwrap();
    let operator = sign_in_as(&pool, &app, &workspace, "operator", Role::Operator, &[]).await;

    let repo = crate::github_transport::Repository {
        owner: "acme",
        name: "tombstone-recapture",
    };
    let pr_number = NonZeroU64::new(515).unwrap();

    let first = {
        let mut tx = pool.begin().await.unwrap();
        let stored = crate::github_store::store_capture(
            &mut tx,
            Some(&store),
            &workspace,
            &repo,
            pr_number,
            deterministic_github_capture(),
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
        stored
    };
    let digest: String = sqlx::query_scalar(
        "SELECT artifact_digest FROM github_change_captures
         WHERE workspace_id = $1 AND check_id = $2",
    )
    .bind(&workspace)
    .bind(&first.check_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(store.read(&digest).await.is_ok());

    // Tombstone the check via retention run.
    let (status, _) = send_json(
        &app,
        Method::PUT,
        "/api/retention/rules/connector_receipts",
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "retentionDays": 1,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    sqlx::query(
        "UPDATE checks
         SET checked_at = '2025-01-01T00:00:00Z', retention_due_at = '2025-01-02T00:00:00Z'
         WHERE workspace_id = $1 AND id = $2",
    )
    .bind(&workspace)
    .bind(&first.check_id)
    .execute(&pool)
    .await
    .unwrap();
    let (status, run) = send_json(
        &app,
        Method::POST,
        "/api/retention/run",
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "w1-356-10-run",
            "evidenceClass": "connector_receipts",
            "reason": "Tombstone GitHub PR check",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{run}");
    assert_eq!(run["deletedCount"], 1, "{run}");
    assert!(store.read(&digest).await.is_err());

    // Re-capturing the tombstoned PR succeeds idempotently without ConflictingRecord and without
    // resurrecting deleted observations, capture metadata, or blob bytes.
    let recapture = {
        let mut tx = pool.begin().await.unwrap();
        let stored = crate::github_store::store_capture(
            &mut tx,
            Some(&store),
            &workspace,
            &repo,
            pr_number,
            deterministic_github_capture(),
        )
        .await
        .expect("re-capturing a tombstoned GitHub PR must not return ConflictingRecord");
        tx.commit().await.unwrap();
        stored
    };
    assert_eq!(recapture.check_id, first.check_id);

    let (tombstoned, obs_count, cap_count): (bool, i64, i64) = sqlx::query_as(
        "SELECT
             (SELECT tombstoned_at IS NOT NULL FROM checks WHERE workspace_id = $1 AND id = $2),
             (SELECT count(*) FROM observations WHERE workspace_id = $1 AND check_id = $2),
             (SELECT count(*) FROM github_change_captures WHERE workspace_id = $1 AND check_id = $2)",
    )
    .bind(&workspace)
    .bind(&first.check_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(tombstoned);
    assert_eq!(obs_count, 0);
    assert_eq!(cap_count, 0);
    assert!(
        store.read(&digest).await.is_err(),
        "re-capturing tombstoned PR must not resurrect deleted blob bytes"
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn scheduled_noop_run_preserves_last_run_and_delete_tombstoned_doc_returns_409_tombstoned() {
    let _job_guard = JOB_RUN_ONCE_GUARD.read().await;
    let pool = test_pool().await;
    let (_dir, store, app) = build_signed_app(pool.clone());
    let workspace = access::random_token().unwrap();
    let operator = sign_in_as(&pool, &app, &workspace, "operator", Role::Operator, &[]).await;

    let doc_bytes = format!("%PDF-1.7 noop-356-36 {workspace}").into_bytes();
    let doc_id = upload_document(
        &app,
        &workspace,
        "operator",
        &operator,
        "w1-356-36-doc",
        "NoOpDoc",
        "noop.pdf",
        "application/pdf",
        &doc_bytes,
    )
    .await;

    let (status, _) = send_json(
        &app,
        Method::PUT,
        "/api/retention/rules/uploaded_documents",
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "retentionDays": 1,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    sqlx::query(
        "UPDATE evidence_document_versions
         SET uploaded_at = '2025-01-01T00:00:00Z', retention_due_at = '2025-01-02T00:00:00Z'
         WHERE workspace_id = $1 AND document_id = $2",
    )
    .bind(&workspace)
    .bind(doc_id.parse::<i64>().unwrap())
    .execute(&pool)
    .await
    .unwrap();

    // Run manual retention once: deletes 1 document and sets overview.lastRun.
    let (status, manual_run) = send_json(
        &app,
        Method::POST,
        "/api/retention/run",
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "w1-356-36-run",
            "evidenceClass": "uploaded_documents",
            "reason": "Delete expired doc",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{manual_run}");
    assert_eq!(manual_run["deletedCount"], 1, "{manual_run}");
    let manual_run_id = manual_run["run"]["id"].as_str().unwrap().to_owned();

    // Scheduled pass with 0 due and 0 held MUST skip inserting an evidence_retention_runs row and
    // preserve overview.lastRun pointing to the real run.
    let outcome = execute_retention_run(
        &pool,
        Some(&store),
        ExecuteRunParams {
            workspace_id: &workspace,
            actor_member_id: SYSTEM_RETENTION_ACTOR,
            trigger: DeletionTrigger::Schedule,
            evidence_class: None,
            reason: None,
            request_id: None,
            request_digest: None,
        },
    )
    .await
    .unwrap();
    assert_eq!(outcome.deleted_count, 0);
    assert_eq!(outcome.held_count, 0);
    assert!(outcome.run.is_none());

    let run_rows: i64 =
        sqlx::query_scalar("SELECT count(*) FROM evidence_retention_runs WHERE workspace_id = $1")
            .bind(&workspace)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(run_rows, 1);

    let (status, overview_resp) = send_json(
        &app,
        Method::GET,
        "/api/retention/overview",
        &operator,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{overview_resp}");
    assert_eq!(
        overview_resp["lastRun"]["id"], manual_run_id,
        "scheduled 0/0 no-op must preserve lastRun: {overview_resp}"
    );

    // Scheduled pass with deleted_count == 0 && held_count > 0 MUST ALSO skip inserting a row
    // so 30s ticks do not flood evidence_retention_runs or overwrite overview.lastRun while
    // expired records remain held.
    let held_doc_bytes = format!("%PDF-1.7 held-356-36 {workspace}").into_bytes();
    let held_doc_id = upload_document(
        &app,
        &workspace,
        "operator",
        &operator,
        "w1-356-36-held-doc",
        "HeldNoOpDoc",
        "held-noop.pdf",
        "application/pdf",
        &held_doc_bytes,
    )
    .await;
    sqlx::query(
        "UPDATE evidence_document_versions
         SET uploaded_at = '2025-01-01T00:00:00Z', retention_due_at = '2025-01-02T00:00:00Z'
         WHERE workspace_id = $1 AND document_id = $2",
    )
    .bind(&workspace)
    .bind(held_doc_id.parse::<i64>().unwrap())
    .execute(&pool)
    .await
    .unwrap();
    let (status, hold_resp) = send_json(
        &app,
        Method::POST,
        "/api/retention/legal-holds",
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "w1-356-36-hold",
            "evidenceClass": "uploaded_documents",
            "recordId": format!("{held_doc_id}:v1"),
            "title": "Hold expired doc",
            "reason": "Keep expired doc held during scheduled tick",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{hold_resp}");

    let held_only_outcome = execute_retention_run(
        &pool,
        Some(&store),
        ExecuteRunParams {
            workspace_id: &workspace,
            actor_member_id: SYSTEM_RETENTION_ACTOR,
            trigger: DeletionTrigger::Schedule,
            evidence_class: None,
            reason: None,
            request_id: None,
            request_digest: None,
        },
    )
    .await
    .unwrap();
    assert_eq!(held_only_outcome.deleted_count, 0);
    assert_eq!(held_only_outcome.held_count, 1);
    assert!(held_only_outcome.run.is_none());

    let run_rows_after_held: i64 =
        sqlx::query_scalar("SELECT count(*) FROM evidence_retention_runs WHERE workspace_id = $1")
            .bind(&workspace)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(run_rows_after_held, 1);

    let (status, overview_after_held) = send_json(
        &app,
        Method::GET,
        "/api/retention/overview",
        &operator,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{overview_after_held}");
    assert_eq!(
        overview_after_held["lastRun"]["id"], manual_run_id,
        "scheduled 0-deleted/1-held tick must preserve lastRun: {overview_after_held}"
    );

    // DELETE on a tombstoned document version must return 409 evidence_tombstoned.
    let (status, del_resp) = send_json(
        &app,
        Method::DELETE,
        &format!("/api/documents/{doc_id}/versions/1"),
        &operator,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{del_resp}");
    assert_eq!(del_resp["error"], "evidence_tombstoned", "{del_resp}");
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn w2_356_8_and_9_holders_current_revision_submissions_indirect_engagements_and_tombstone_submit()
 {
    let _job_guard = JOB_RUN_ONCE_GUARD.read().await;
    let pool = test_pool().await;
    let (_dir, store, app) = build_signed_app(pool.clone());
    let workspace = access::random_token().unwrap();
    let operator = sign_in_as(&pool, &app, &workspace, "operator", Role::Operator, &[]).await;
    let reviewer_op = sign_in_as(&pool, &app, &workspace, "rev-op", Role::Operator, &[]).await;
    let _auditor = sign_in_as(&pool, &app, &workspace, "auditor", Role::Reviewer, &[]).await;

    let ctrl_id = create_control(
        &app,
        &workspace,
        "operator",
        &operator,
        "w2-8-ctrl",
        "CC8.1 Holder Semantics",
    )
    .await;

    // 1. Upload documents for submission states (pending, accepted, returned, rejected) & indirect links.
    let upload_doc = |req_id: &str, title: &str, name: &str| {
        let app = app.clone();
        let workspace = workspace.clone();
        let operator = operator.clone();
        let req_id = req_id.to_owned();
        let title = title.to_owned();
        let name = name.to_owned();
        async move {
            let bytes = format!("%PDF-1.7 {req_id} {workspace}").into_bytes();
            let id = upload_document(
                &app,
                &workspace,
                "operator",
                &operator,
                &req_id,
                &title,
                &name,
                "application/pdf",
                &bytes,
            )
            .await;
            (id, bytes)
        }
    };

    let (doc_pending, _) = upload_doc("w2-8-pending", "PendingSubDoc", "pending.pdf").await;
    let (doc_accepted, _) = upload_doc("w2-8-accepted", "AcceptedSubDoc", "accepted.pdf").await;
    let (doc_returned, bytes_returned) =
        upload_doc("w2-8-returned", "ReturnedSubDoc", "returned.pdf").await;
    let (doc_rejected, bytes_rejected) =
        upload_doc("w2-8-rejected", "RejectedSubDoc", "rejected.pdf").await;
    let (doc_change, bytes_change) = upload_doc("w2-8-change", "ChangeIndDoc", "change.pdf").await;
    let (doc_vendor, bytes_vendor) = upload_doc("w2-8-vendor", "VendorIndDoc", "vendor.pdf").await;
    let (doc_incident, bytes_incident) =
        upload_doc("w2-8-incident", "IncidentIndDoc", "incident.pdf").await;
    let (doc_nc, bytes_nc) = upload_doc("w2-8-nc", "NcIndDoc", "nc.pdf").await;

    // Create 4 evidence requests on rev 1 and submit each document.
    let submit_req = |key: &str, doc_id: &str| {
        let app = app.clone();
        let workspace = workspace.clone();
        let operator = operator.clone();
        let ctrl_id = ctrl_id.clone();
        let key = key.to_owned();
        let doc_id = doc_id.to_owned();
        async move {
            let (st, created) = send_json(
                &app,
                Method::POST,
                &format!("/api/controls/{ctrl_id}/evidence-requests"),
                &operator,
                Some(json!({
                    "workspaceId": workspace,
                    "memberId": "operator",
                    "requestId": format!("w2-8-req-{key}"),
                    "expectedRevision": 1,
                    "assigneeMemberId": "operator",
                    "prompt": format!("Provide {key} evidence"),
                    "dueOn": "2030-06-01",
                })),
            )
            .await;
            assert_eq!(st, StatusCode::CREATED, "{created}");
            let req_id = created["request"]["id"].as_str().unwrap().to_owned();

            let (st, sub) = send_json(
                &app,
                Method::POST,
                &format!("/api/controls/{ctrl_id}/evidence-requests/{req_id}/submit"),
                &operator,
                Some(json!({
                    "workspaceId": workspace,
                    "memberId": "operator",
                    "requestId": format!("w2-8-sub-{key}"),
                    "submission": {
                        "kind": "document",
                        "title": format!("Submitted {key}"),
                        "documentId": doc_id,
                        "version": 1,
                        "evidenceOn": "2026-01-10",
                    },
                })),
            )
            .await;
            assert_eq!(st, StatusCode::CREATED, "{sub}");
            req_id
        }
    };

    let _req_pending = submit_req("pending", &doc_pending).await;
    let req_accepted = submit_req("accepted", &doc_accepted).await;
    let req_returned = submit_req("returned", &doc_returned).await;
    let req_rejected = submit_req("rejected", &doc_rejected).await;

    for (req_id, kind, key) in [
        (&req_accepted, "accepted", "acc"),
        (&req_returned, "returned", "ret"),
        (&req_rejected, "rejected", "rej"),
    ] {
        let (st, rev) = send_json(
            &app,
            Method::POST,
            &format!("/api/controls/{ctrl_id}/evidence-requests/{req_id}/review"),
            &reviewer_op,
            Some(json!({
                "workspaceId": workspace,
                "memberId": "rev-op",
                "requestId": format!("w2-8-rev-{key}"),
                "attempt": 1,
                "review": { "kind": kind, "reason": format!("Marked {kind}") },
            })),
        )
        .await;
        assert_eq!(st, StatusCode::CREATED, "{rev}");
    }

    // Seed indirect open engagement referencing change, vendor review, incident, nonconformity
    // (both effectiveness review doc and check_id), and applicability statement receipt link!
    insert_check_with_observation(
        &pool,
        &workspace,
        "chk-w2-8-nc",
        "2025-01-01T00:00:00Z",
        "Check referenced by nonconformity",
    )
    .await;
    insert_check_with_observation(
        &pool,
        &workspace,
        "chk-w2-8-soa",
        "2025-01-01T00:00:00Z",
        "Check referenced by applicability statement",
    )
    .await;
    let d_soa = fetch_check_revision_digest(&app, &operator, "chk-w2-8-soa").await;
    insert_check_with_observation(
        &pool,
        &workspace,
        "chk-w2-8-anchor",
        "2026-06-01T00:00:00Z",
        "Non-due anchor check for engagement",
    )
    .await;
    let d_anchor = fetch_check_revision_digest(&app, &operator, "chk-w2-8-anchor").await;
    let ctrl_id_num: i64 = ctrl_id.parse().unwrap();

    // Build the open engagement (anchored on non-due chk-w2-8-anchor).
    let (st, eng_resp) = send_json(
        &app,
        Method::POST,
        "/api/audit-engagements",
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "w2-8-eng",
            "title": "Indirect Holder Engagement",
            "periodFrom": "2025-01-01",
            "periodUntil": "2026-12-31",
            "accessStartsOn": "2026-01-01",
            "accessEndsOn": "2999-12-31",
            "reviewerMemberId": "auditor",
            "selections": [{
                "kind": "check",
                "checkId": "chk-w2-8-anchor",
                "evidenceRevisionDigest": d_anchor,
            }],
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{eng_resp}");
    let eng_id = eng_resp["id"].as_str().unwrap().to_owned();
    release_engagement(&app, &workspace, "operator", &operator, &eng_id).await;

    // 1) Change record + linked doc_change + audit_engagement_changes
    let change_id: i64 = sqlx::query_scalar(
        "INSERT INTO change_records
             (workspace_id, title, category, change_type, state, requester_member_id, request_id, request_digest)
         VALUES ($1, 'Deploy patch', 'cloud-console-and-iam', 'normal', 'draft', 'operator', 'w2-8-chg', $2)
         RETURNING id",
    )
    .bind(&workspace)
    .bind(vec![1u8; 32])
    .fetch_one(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO change_record_evidence_documents
             (workspace_id, change_id, document_id, document_version, linked_by_member_id)
         VALUES ($1, $2, $3, 1, 'operator')",
    )
    .bind(&workspace)
    .bind(change_id)
    .bind(doc_change.parse::<i64>().unwrap())
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO audit_engagement_changes (workspace_id, engagement_id, change_id)
         VALUES ($1, $2, $3)",
    )
    .bind(&workspace)
    .bind(&eng_id)
    .bind(change_id)
    .execute(&pool)
    .await
    .unwrap();

    // 2) Vendor + vendor review referencing doc_vendor + audit_engagement_vendors
    let (st, vendor_resp) = send_json(
        &app,
        Method::POST,
        "/api/vendors",
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "w2-8-vendor",
            "name": "Holder Vendor",
            "service": "Hosted service",
            "ownerMemberId": "operator",
            "dataShared": "personal",
            "processingRole": "processor",
            "country": "Ireland",
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{vendor_resp}");
    let vendor_id: i64 = vendor_resp["vendor"]["id"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();
    sqlx::query(
        "INSERT INTO vendor_reviews
             (workspace_id, vendor_id, vendor_revision, reviewed_on, reviewer_member_id,
              report_document_id, report_version, decision, decision_notes)
         VALUES ($1, $2, 1, '2026-01-10', 'operator', $3, 1, 'continue', 'Reviewed')",
    )
    .bind(&workspace)
    .bind(vendor_id)
    .bind(doc_vendor.parse::<i64>().unwrap())
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO audit_engagement_vendors (workspace_id, engagement_id, vendor_id)
         VALUES ($1, $2, $3)",
    )
    .bind(&workspace)
    .bind(&eng_id)
    .bind(vendor_id)
    .execute(&pool)
    .await
    .unwrap();

    // 3) Incident + incident_documents referencing doc_incident + audit_engagement_incidents
    let (st, inc_resp) = send_json(
        &app,
        Method::POST,
        "/api/incidents",
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "w2-8-inc",
            "title": "Holder Incident",
            "description": "Incident description",
            "kind": "security",
            "severity": "medium",
            "detectedAt": "2026-01-10T00:00:00Z",
            "ownerMemberId": "operator",
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{inc_resp}");
    let inc_id: i64 = inc_resp["incident"]["id"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();
    sqlx::query(
        "INSERT INTO incident_documents (workspace_id, incident_id, document_id)
         VALUES ($1, $2, $3)",
    )
    .bind(&workspace)
    .bind(inc_id)
    .bind(doc_incident.parse::<i64>().unwrap())
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO audit_engagement_incidents
             (workspace_id, engagement_id, incident_id, pinned_by_member_id)
         VALUES ($1, $2, $3, 'operator')",
    )
    .bind(&workspace)
    .bind(&eng_id)
    .bind(inc_id)
    .execute(&pool)
    .await
    .unwrap();

    // 4) Nonconformity linked to chk-w2-8-nc + effectiveness review linked to doc_nc + audit_engagement_nonconformities
    let nc_id: i64 = sqlx::query_scalar(
        "INSERT INTO nonconformities
             (workspace_id, source_kind, check_id, discovered_on, created_by_member_id, request_id, request_digest)
         VALUES ($1, 'failed_check', 'chk-w2-8-nc', '2026-01-12', 'operator', 'w2-8-nc', $2)
         RETURNING id",
    )
    .bind(&workspace)
    .bind(vec![3u8; 32])
    .fetch_one(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO nonconformity_revisions
             (workspace_id, nonconformity_id, revision, title, description, severity, owner_member_id,
              due_on, status, revised_by_member_id, request_id, request_digest)
         VALUES ($1, $2, 1, 'NC Title', 'NC Desc', 'high', 'operator', '2030-01-01', 'open',
                 'operator', 'w2-8-ncrev', $3)",
    )
    .bind(&workspace)
    .bind(nc_id)
    .bind(vec![4u8; 32])
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO nonconformity_effectiveness_reviews
             (workspace_id, nonconformity_id, nonconformity_revision, reviewed_owner_member_id,
              reviewer_member_id, reviewed_on, outcome, notes, evidence_document_id,
              evidence_document_version, request_id, request_digest)
         VALUES ($1, $2, 1, 'operator', 'rev-op', '2026-01-15', 'effective', 'Verified', $3, 1, 'w2-8-eff', $4)",
    )
    .bind(&workspace)
    .bind(nc_id)
    .bind(doc_nc.parse::<i64>().unwrap())
    .bind(vec![5u8; 32])
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO audit_engagement_nonconformities
             (workspace_id, engagement_id, nonconformity_id, nonconformity_revision)
         VALUES ($1, $2, $3, 1)",
    )
    .bind(&workspace)
    .bind(&eng_id)
    .bind(nc_id)
    .execute(&pool)
    .await
    .unwrap();

    // 5) Applicability statement + receipt link referencing chk-w2-8-soa + audit_engagement_applicability_statements
    sqlx::query(
        "INSERT INTO review_evidence_receipts (workspace_id, check_id, evidence_revision_digest, evidence)
         VALUES ($1, 'chk-w2-8-soa', $2, '{\"id\":\"chk-w2-8-soa\"}'::jsonb)
         ON CONFLICT DO NOTHING",
    )
    .bind(&workspace)
    .bind(&d_soa)
    .execute(&pool)
    .await
    .unwrap();
    let stmt_id: i64 = sqlx::query_scalar(
        "INSERT INTO program_applicability_statements
             (workspace_id, title, created_by_member_id, request_id)
         VALUES ($1, 'SoA 2026', 'operator', 'w2-8-soa')
         RETURNING id",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO applicability_statement_entries
             (workspace_id, statement_id, control_id, control_revision)
         VALUES ($1, $2, $3, 1)",
    )
    .bind(&workspace)
    .bind(stmt_id)
    .bind(ctrl_id_num)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO applicability_statement_receipt_links
             (workspace_id, statement_id, control_id, link_id, check_id, evidence_revision_digest)
         VALUES ($1, $2, $3, 1, 'chk-w2-8-soa', $4)",
    )
    .bind(&workspace)
    .bind(stmt_id)
    .bind(ctrl_id_num)
    .bind(&d_soa)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO audit_engagement_applicability_statements
             (workspace_id, engagement_id, statement_id)
         VALUES ($1, $2, $3)",
    )
    .bind(&workspace)
    .bind(&eng_id)
    .bind(stmt_id)
    .execute(&pool)
    .await
    .unwrap();

    // Configure 1-day retention & backdate ALL documents and checks.
    for class in ["uploaded_documents", "connector_receipts"] {
        let (st, resp) = send_json(
            &app,
            Method::PUT,
            &format!("/api/retention/rules/{class}"),
            &operator,
            Some(json!({ "workspaceId": workspace, "memberId": "operator", "retentionDays": 1 })),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{resp}");
    }
    sqlx::query(
        "UPDATE evidence_document_versions
         SET uploaded_at = '2025-01-01T00:00:00Z', retention_due_at = '2025-01-02T00:00:00Z'
         WHERE workspace_id = $1",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "UPDATE checks SET retention_due_at = '2025-01-02T00:00:00Z'
         WHERE workspace_id = $1 AND id <> 'chk-w2-8-anchor'",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "UPDATE checks SET retention_due_at = NULL
         WHERE workspace_id = $1 AND id = 'chk-w2-8-anchor'",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();

    // Verify DELETE /api/documents/{id}/versions/1 agrees on every indirect & submission holder!
    for held_doc in [
        &doc_pending,
        &doc_accepted,
        &doc_change,
        &doc_vendor,
        &doc_incident,
        &doc_nc,
    ] {
        let (st, del) = send_json(
            &app,
            Method::DELETE,
            &format!("/api/documents/{held_doc}/versions/1"),
            &operator,
            None,
        )
        .await;
        assert_eq!(st, StatusCode::CONFLICT, "{held_doc}: {del}");
        assert_eq!(del["error"], "document_version_held", "{held_doc}: {del}");
    }
    for unheld_doc in [&doc_returned, &doc_rejected] {
        let (st, del) = send_json(
            &app,
            Method::DELETE,
            &format!("/api/documents/{unheld_doc}/versions/1"),
            &operator,
            None,
        )
        .await;
        assert_eq!(st, StatusCode::CONFLICT, "{unheld_doc}: {del}");
        assert_eq!(
            del["error"], "document_version_retained",
            "returned/rejected submission must NOT hold {unheld_doc}: {del}"
        );
    }

    // Run retention #1: ONLY doc_returned and doc_rejected are deleted (2 deleted, 8 held: 6 docs + 2 checks)!
    let (st, run1) = send_json(
        &app,
        Method::POST,
        "/api/retention/run",
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "w2-8-run-1",
            "reason": "Delete returned/rejected submissions while holding active & indirect",
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{run1}");
    assert_eq!(run1["deletedCount"], 2, "{run1}");
    assert_eq!(run1["heldCount"], 8, "{run1}");
    assert!(
        store
            .read(&sha256_hex_bytes(&bytes_returned))
            .await
            .is_err()
    );
    assert!(
        store
            .read(&sha256_hex_bytes(&bytes_rejected))
            .await
            .is_err()
    );
    assert!(store.read(&sha256_hex_bytes(&bytes_change)).await.is_ok());
    assert!(store.read(&sha256_hex_bytes(&bytes_vendor)).await.is_ok());
    assert!(store.read(&sha256_hex_bytes(&bytes_incident)).await.is_ok());
    assert!(store.read(&sha256_hex_bytes(&bytes_nc)).await.is_ok());

    // 356-9: Submitting tombstoned doc_returned to a fresh evidence request MUST return 409 evidence_tombstoned!
    let (st, open_req) = send_json(
        &app,
        Method::POST,
        &format!("/api/controls/{ctrl_id}/evidence-requests"),
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "w2-9-req",
            "expectedRevision": 1,
            "assigneeMemberId": "operator",
            "prompt": "Try submitting tombstoned version",
            "dueOn": "2030-06-01",
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{open_req}");
    let open_req_id = open_req["request"]["id"].as_str().unwrap();
    let (st, tomb_sub) = send_json(
        &app,
        Method::POST,
        &format!("/api/controls/{ctrl_id}/evidence-requests/{open_req_id}/submit"),
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "w2-9-sub-tomb",
            "submission": {
                "kind": "document",
                "title": "Tombstoned file",
                "documentId": doc_returned,
                "version": 1,
                "evidenceOn": "2026-01-10",
            },
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CONFLICT, "{tomb_sub}");
    assert_eq!(tomb_sub["error"], "evidence_tombstoned", "{tomb_sub}");

    // Complete engagement & revise control to rev 2 -> ALL remaining 6 docs + 2 checks are deleted by real retention run!
    complete_engagement(&app, &workspace, "operator", &operator, &eng_id).await;
    revise_control(
        &app,
        &workspace,
        "operator",
        &operator,
        &ctrl_id,
        1,
        "w2-8-rev2",
        "CC8.1 Holder Semantics",
    )
    .await;
    let (st, run2) = send_json(
        &app,
        Method::POST,
        "/api/retention/run",
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "w2-8-run-2",
            "reason": "Release superseded revision and completed indirect engagement holders",
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{run2}");
    assert_eq!(run2["deletedCount"], 8, "{run2}");
    assert_eq!(run2["heldCount"], 0, "{run2}");
    for bytes in [&bytes_change, &bytes_vendor, &bytes_incident, &bytes_nc] {
        assert!(store.read(&sha256_hex_bytes(bytes)).await.is_err());
    }
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn w2_356_11_18_25_37_38_limits_body_size_pagination_csv_nested_id_and_download_audit() {
    let _job_guard = JOB_RUN_ONCE_GUARD.read().await;
    let pool = test_pool().await;
    let (_dir, _store, app) = build_signed_app(pool.clone());
    let workspace = access::random_token().unwrap();
    let operator = sign_in_as(&pool, &app, &workspace, "operator", Role::Operator, &[]).await;
    let participant = sign_in_as(&pool, &app, &workspace, "part-dl", Role::Participant, &[]).await;

    // 356-11: OpenAPI extension publishes kept limits & real PROTECTED_CHECK_FIELDS (without "title").
    let openapi = crate::contract().unwrap();
    let ext = openapi
        .extensions
        .as_ref()
        .and_then(|e| e.get(super::EVIDENCE_RETENTION_LIMITS_EXTENSION))
        .expect("x-evidence-retention-limits must be published in OpenAPI");
    assert_eq!(ext["minRetentionDays"], 1);
    assert_eq!(ext["pollIntervalSeconds"], 30);
    assert_eq!(
        ext["protectedCheckFields"],
        json!(["id", "status", "rule", "checkedAt"])
    );

    // 356-11 + 356-18: retentionDays > 65535 succeeds, overflow (> year 9999) returns 400 even on
    // 0-row class, and a 2000-character multi-byte UTF-8 reason (8000 bytes) never hits 413!
    let utf8_reason = "é".repeat(2000);
    let (st, ok_large) = send_json(
        &app,
        Method::PUT,
        "/api/retention/rules/uploaded_documents",
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "retentionDays": 100_000,
            "reason": utf8_reason,
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{ok_large}");
    assert_eq!(ok_large["rule"]["retentionDays"], 100_000);

    let (st, overflow) = send_json(
        &app,
        Method::PUT,
        "/api/retention/rules/activity_log",
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "retentionDays": 3_000_000,
        })),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST, "{overflow}");
    assert_eq!(overflow["error"], "invalid_request", "{overflow}");

    let (st, valid_activity_rule) = send_json(
        &app,
        Method::PUT,
        "/api/retention/rules/activity_log",
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "retentionDays": 365,
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{valid_activity_rule}");
    assert_eq!(valid_activity_rule["rule"]["retentionDays"], 365);

    let (st, utf8_run) = send_json(
        &app,
        Method::POST,
        "/api/retention/run",
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "w2-18-utf8-run",
            "reason": utf8_reason,
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{utf8_run}");

    // 356-37: RFC 4180 CSV cell redaction preserves quotes, commas, and embedded newlines, AND
    // >50 terms/fields are accepted without an artificial 50 cap (`356-11`).
    let csv_bytes =
        b"name,note\r\n\"Doe, Alice\",\"Line 1\nContact alice@example.com, urgent\"\r\n";
    let csv_doc = upload_document(
        &app,
        &workspace,
        "operator",
        &operator,
        "w2-37-csv",
        "CsvLog",
        "export.csv",
        "text/csv",
        csv_bytes,
    )
    .await;
    let mut many_fields: Vec<String> = (0..55).map(|i| format!("field_{i}")).collect();
    let mut many_terms: Vec<String> = (0..55).map(|i| format!("nomatch-{i}")).collect();
    many_terms.push("alice@example.com".to_owned());
    many_fields.push("email".to_owned());
    let (st, csv_red) = send_json(
        &app,
        Method::POST,
        &format!("/api/documents/{csv_doc}/versions/1/redactions/text"),
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "w2-37-csv-red",
            "redactedFields": many_fields,
            "redactTerms": many_terms,
            "reason": "Mask email in CSV with >50 terms",
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{csv_red}");
    let csv_red_id = csv_red["redaction"]["id"].as_str().unwrap().to_owned();

    // 356-38: Operator download succeeds & logs document_downloaded; unauthorized role gets
    // 403 document_access_denied AND logs document_access_denied!
    let (st, _, csv_dl) = raw_request(
        &app,
        Method::GET,
        &format!("/api/documents/{csv_doc}/versions/1/redactions/{csv_red_id}/download"),
        &operator,
        None,
        Vec::new(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let csv_str = String::from_utf8(csv_dl).unwrap();
    assert!(csv_str.contains("\"Doe, Alice\""), "{csv_str}");
    assert!(
        csv_str.contains("\"Line 1\nContact [REDACTED], urgent\""),
        "{csv_str}"
    );
    assert!(!csv_str.contains("alice@example.com"), "{csv_str}");

    let (st, part_denied) = send_json(
        &app,
        Method::GET,
        &format!("/api/documents/{csv_doc}/versions/1/redactions/{csv_red_id}/download"),
        &participant,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN, "{part_denied}");
    assert_eq!(part_denied["error"], "document_access_denied");

    let (dl_events, denied_events): (i64, i64) = sqlx::query_as(
        "SELECT
             (SELECT count(*) FROM access_events
              WHERE workspace_id = $1 AND kind = 'document_downloaded'
                AND member_id = 'operator' AND document_id = $2),
             (SELECT count(*) FROM access_events
              WHERE workspace_id = $1 AND kind = 'document_access_denied'
                AND member_id = 'part-dl' AND document_id = $2)",
    )
    .bind(&workspace)
    .bind(csv_doc.parse::<i64>().unwrap())
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!((dl_events, denied_events), (1, 1));

    // 356-37: Bare "id" in check redactedFields leaves observations[*].id untouched -> 409 redaction_unchanged.
    insert_check_with_observation(
        &pool,
        &workspace,
        "chk-w2-37",
        "2026-01-12T00:00:00Z",
        "detail-0",
    )
    .await;
    let chk_digest = fetch_check_revision_digest(&app, &operator, "chk-w2-37").await;
    let (st, id_only) = send_json(
        &app,
        Method::POST,
        &format!("/api/checks/chk-w2-37/revisions/{chk_digest}/redactions"),
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "w2-37-id-only",
            "redactedFields": ["id"],
            "reason": "Must not mutate nested observation id",
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CONFLICT, "{id_only}");
    assert_eq!(id_only["error"], "redaction_unchanged");

    // 356-25: Cursor pagination across 31 document redactions and 31 check redactions (30 + 1).
    for i in 1..=30 {
        let (st, r) = send_json(
            &app,
            Method::POST,
            &format!("/api/documents/{csv_doc}/versions/1/redactions/text"),
            &operator,
            Some(json!({
                "workspaceId": workspace,
                "memberId": "operator",
                "requestId": format!("w2-25-doc-{i}"),
                "redactedFields": ["email"],
                "redactTerms": ["alice@example.com"],
                "reason": format!("Doc page item {i}"),
            })),
        )
        .await;
        assert_eq!(st, StatusCode::CREATED, "{r}");
    }
    let (st, doc_p1) = send_json(
        &app,
        Method::GET,
        &format!("/api/documents/{csv_doc}/versions/1/redactions"),
        &operator,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{doc_p1}");
    assert_eq!(doc_p1["redactions"].as_array().unwrap().len(), 30);
    let doc_cursor = doc_p1["nextBefore"].as_str().unwrap();
    let (st, doc_p2) = send_json(
        &app,
        Method::GET,
        &format!("/api/documents/{csv_doc}/versions/1/redactions?before={doc_cursor}"),
        &operator,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{doc_p2}");
    assert_eq!(doc_p2["redactions"].as_array().unwrap().len(), 1);
    assert!(doc_p2["nextBefore"].is_null(), "{doc_p2}");

    for i in 1..=31 {
        let (st, r) = send_json(
            &app,
            Method::POST,
            &format!("/api/checks/chk-w2-37/revisions/{chk_digest}/redactions"),
            &operator,
            Some(json!({
                "workspaceId": workspace,
                "memberId": "operator",
                "requestId": format!("w2-25-chk-{i}"),
                "redactedFields": ["repository"],
                "reason": format!("Check page item {i}"),
            })),
        )
        .await;
        assert_eq!(st, StatusCode::CREATED, "{r}");
    }
    let (st, chk_p1) = send_json(
        &app,
        Method::GET,
        &format!("/api/checks/chk-w2-37/revisions/{chk_digest}/redactions"),
        &operator,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{chk_p1}");
    assert_eq!(chk_p1["redactions"].as_array().unwrap().len(), 30);
    let chk_cursor = chk_p1["nextBefore"].as_str().unwrap();
    let (st, chk_p2) = send_json(
        &app,
        Method::GET,
        &format!("/api/checks/chk-w2-37/revisions/{chk_digest}/redactions?before={chk_cursor}"),
        &operator,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{chk_p2}");
    assert_eq!(chk_p2["redactions"].as_array().unwrap().len(), 1);
    assert!(chk_p2["nextBefore"].is_null(), "{chk_p2}");
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn w2_356_12_code_host_identities_and_prowler_shared_scan_retention_erasure() {
    let _job_guard = JOB_RUN_ONCE_GUARD.read().await;
    let pool = test_pool().await;
    let (_dir, store, app) = build_signed_app(pool.clone());
    let workspace = access::random_token().unwrap();
    let operator = sign_in_as(&pool, &app, &workspace, "operator", Role::Operator, &[]).await;

    // --- Part A: All 6 `0162` code-host identity tables live under people_records (356-47) ---
    let old_ts = "2025-01-01T00:00:00Z";
    sqlx::query(
        "INSERT INTO azure_devops_identities
             (workspace_id, identity_key, identity_id, principal_name, mail_address, last_seen_at)
         VALUES ($1, 'ado-key-1', 'uid-1', 'alice@ado.test', 'alice@ado.test', $2::timestamptz)",
    )
    .bind(&workspace)
    .bind(old_ts)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO azure_devops_pr_authors
             (workspace_id, repository_id, pull_request_id, created_by_id, created_by_unique_name, updated_at)
         VALUES ($1, 'org:proj:repo-1', 42, 'uid-2', 'bob@ado.test', $2::timestamptz)",
    )
    .bind(&workspace)
    .bind(old_ts)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO bitbucket_workspace_identities
             (workspace_id, user_uuid, account_id, display_name, last_seen_at)
         VALUES ($1, '{bb-uuid-1}', 'bb-acc-1', 'Carol BB', $2::timestamptz)",
    )
    .bind(&workspace)
    .bind(old_ts)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO gitlab_project_identities
             (workspace_id, project_id, username_lower, gitlab_user_id, username, last_seen_at)
         VALUES ($1, 101, 'dave', 701, 'Dave', $2::timestamptz)",
    )
    .bind(&workspace)
    .bind(old_ts)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO gitlab_observed_mrs
             (workspace_id, project_id, merge_request_iid, author_user_id, author_username, updated_at)
         VALUES ($1, 101, 55, 702, 'eve', $2::timestamptz)",
    )
    .bind(&workspace)
    .bind(old_ts)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO gitlab_retrospective_approvals
             (workspace_id, project_id, merge_request_iid, approver_member_id,
              approver_gitlab_username, approver_email, approved_at, reason)
         VALUES ($1, 101, 55, 'operator', 'frank_gl', 'frank@gl.test', $2::timestamptz, 'Emergency approval')",
    )
    .bind(&workspace)
    .bind(old_ts)
    .execute(&pool)
    .await
    .unwrap();

    // Negative check (356-47): none of the six `0162` tables are governed by `connector_receipts`.
    let (st, wrong_hold) = send_json(
        &app,
        Method::POST,
        "/api/retention/legal-holds",
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "w2-12-hold-bb-wrong-class",
            "evidenceClass": "connector_receipts",
            "recordId": "bitbucket_identity:{bb-uuid-1}",
            "title": "Wrong class hold",
            "reason": "Must fail under connector_receipts",
        })),
    )
    .await;
    assert_eq!(st, StatusCode::NOT_FOUND, "{wrong_hold}");

    let (st, wrong_status) = send_json(
        &app,
        Method::GET,
        "/api/retention/records/connector_receipts/bitbucket_identity:%7Bbb-uuid-1%7D/status",
        &operator,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::NOT_FOUND, "{wrong_status}");

    // Configure 1-day retention on connector_receipts (also used by Part B Prowler) and prove it
    // neither previews nor deletes any of the six `0162` identity rows.
    let (st, cr_rule) = send_json(
        &app,
        Method::PUT,
        "/api/retention/rules/connector_receipts",
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "retentionDays": 1,
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{cr_rule}");

    let (st, cr_preview) = send_json(
        &app,
        Method::GET,
        "/api/retention/preview?evidenceClass=connector_receipts",
        &operator,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{cr_preview}");
    assert!(
        cr_preview["eligible"].as_array().unwrap().is_empty()
            && cr_preview["held"].as_array().unwrap().is_empty(),
        "0162 rows must not appear in connector_receipts preview: {cr_preview}"
    );

    let (st, cr_run) = send_json(
        &app,
        Method::POST,
        "/api/retention/run",
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "w2-12-run-cr-empty",
            "evidenceClass": "connector_receipts",
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{cr_run}");
    assert_eq!(cr_run["deletedCount"], 0, "{cr_run}");
    assert_eq!(cr_run["heldCount"], 0, "{cr_run}");

    // Hold bitbucket identity under `people_records`; erase azure_devops_pr_author (colon-containing
    // repo id) via DSR under `people_records`.
    let (st, hold) = send_json(
        &app,
        Method::POST,
        "/api/retention/legal-holds",
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "w2-12-hold-bb",
            "evidenceClass": "people_records",
            "recordId": "bitbucket_identity:{bb-uuid-1}",
            "title": "Hold Bitbucket identity",
            "reason": "Audit preservation",
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{hold}");

    let (st, bb_status) = send_json(
        &app,
        Method::GET,
        "/api/retention/records/people_records/bitbucket_identity:%7Bbb-uuid-1%7D/status",
        &operator,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{bb_status}");
    assert!(
        bb_status["blockers"]
            .as_array()
            .unwrap()
            .iter()
            .any(|b| b["kind"] == "legal_hold"),
        "expected legal_hold blocker under people_records: {bb_status}"
    );

    let (st, dsr) = send_json(
        &app,
        Method::POST,
        "/api/data-subject-requests",
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "w2-12-dsr",
            "receivedOn": "2026-01-10",
            "intakeChannel": "email",
            "processingRole": "controller",
            "requesterType": "employee",
            "requestTypes": ["erasure"],
            "summary": "Erase ADO PR author",
            "ownerMemberId": "operator",
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{dsr}");
    let dsr_id = dsr["request"]["id"].as_str().unwrap();

    let (st, wrong_erased) = send_json(
        &app,
        Method::POST,
        &format!("/api/data-subject-requests/{dsr_id}/erasure/execute"),
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "w2-12-dsr-exec-wrong-class",
            "targets": [{
                "evidenceClass": "connector_receipts",
                "recordId": "azure_devops_pr_author:org:proj:repo-1:42",
            }],
        })),
    )
    .await;
    assert_eq!(st, StatusCode::NOT_FOUND, "{wrong_erased}");

    let (st, erased) = send_json(
        &app,
        Method::POST,
        &format!("/api/data-subject-requests/{dsr_id}/erasure/execute"),
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "w2-12-dsr-exec",
            "targets": [{
                "evidenceClass": "people_records",
                "recordId": "azure_devops_pr_author:org:proj:repo-1:42",
            }],
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{erased}");
    assert_eq!(erased["tombstones"].as_array().unwrap().len(), 1);
    assert_eq!(
        erased["tombstones"][0]["evidenceClass"], "people_records",
        "{erased}"
    );

    // Configure 1-day retention on people_records and run: deletes remaining 4 due rows, holds 1!
    let (st, rule) = send_json(
        &app,
        Method::PUT,
        "/api/retention/rules/people_records",
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "retentionDays": 1,
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{rule}");

    let (st, pr_preview) = send_json(
        &app,
        Method::GET,
        "/api/retention/preview?evidenceClass=people_records",
        &operator,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{pr_preview}");
    let eligible_ids: BTreeSet<&str> = pr_preview["eligible"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|item| item["recordId"].as_str())
        .collect();
    assert_eq!(
        eligible_ids,
        BTreeSet::from([
            "azure_devops_identity:ado-key-1",
            "gitlab_identity:101:dave",
            "gitlab_mr_author:101:55",
            "gitlab_retrospective_approval:101:55",
        ]),
        "{pr_preview}"
    );
    let held_ids: BTreeSet<&str> = pr_preview["held"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|item| item["recordId"].as_str())
        .collect();
    assert_eq!(
        held_ids,
        BTreeSet::from(["bitbucket_identity:{bb-uuid-1}"]),
        "{pr_preview}"
    );

    let (st, run_id) = send_json(
        &app,
        Method::POST,
        "/api/retention/run",
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "w2-12-run-identities",
            "evidenceClass": "people_records",
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{run_id}");
    assert_eq!(run_id["deletedCount"], 4, "{run_id}");
    assert_eq!(run_id["heldCount"], 1, "{run_id}");
    let bb_left: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM bitbucket_workspace_identities WHERE workspace_id = $1",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(bb_left, 1);
    for emptied_table in [
        "azure_devops_identities",
        "azure_devops_pr_authors",
        "gitlab_project_identities",
        "gitlab_observed_mrs",
        "gitlab_retrospective_approvals",
    ] {
        let count: i64 = sqlx::query_scalar(&format!(
            "SELECT count(*) FROM {emptied_table} WHERE workspace_id = $1"
        ))
        .bind(&workspace)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(
            count, 0,
            "{emptied_table} must be emptied by people_records retention/DSR"
        );
    }

    // --- Part B: Prowler 0163 shared-scan sibling safety, blob unlinking & 409 evidence_tombstoned ---
    let (st, settings) = send_json(
        &app,
        Method::PUT,
        "/api/prowler-imports/settings",
        &operator,
        Some(json!({
            "awsAccountId": "123456789012",
            "expectedChecks": [],
            "expectedRegions": [],
            "expectedServices": [],
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{settings}");

    let observed_unix = DateTime::parse_from_rfc3339("2025-01-01T00:00:00Z")
        .unwrap()
        .timestamp();
    let mk_finding = |uid: &str, check_code: &str| {
        json!({
            "class_uid": 2004,
            "type_uid": 200401,
            "category_uid": 2,
            "activity_id": 1,
            "status": "New",
            "status_id": 1,
            "status_code": "PASS",
            "time": observed_unix,
            "cloud": {
                "provider": "aws",
                "region": "us-east-1",
                "account": { "uid": "123456789012" },
            },
            "metadata": {
                "version": "1.5.0",
                "profiles": ["cloud", "datetime"],
                "event_code": check_code,
                "product": { "uid": "prowler", "version": "5.54.0" },
            },
            "finding_info": { "uid": uid, "title": format!("Prowler {check_code}") },
            "resources": [{
                "uid": format!("arn:aws:s3:us-east-1:123456789012:bucket/{uid}"),
                "region": "us-east-1",
                "type": "AwsS3Bucket",
                "group": { "name": "s3" },
            }],
        })
    };
    let prowler_bytes = serde_json::to_vec(&vec![
        mk_finding("prowler-f1", "s3_account_level_public_access_blocks"),
        mk_finding("prowler-f2", "s3_bucket_public_access"),
    ])
    .unwrap();
    let prowler_sha = sha256_hex_bytes(&prowler_bytes);

    let (st, _, imp_body) = raw_request(
        &app,
        Method::POST,
        "/api/prowler-imports?fileName=scan.ocsf.json",
        &operator,
        Some("application/json"),
        prowler_bytes.clone(),
    )
    .await;
    let imp: Value = serde_json::from_slice(&imp_body).unwrap();
    assert_eq!(st, StatusCode::CREATED, "{imp}");
    let scan_id = imp["import"]["id"].as_str().unwrap().to_owned();
    assert!(store.read(&prowler_sha).await.is_ok());

    let finding_checks: Vec<String> = sqlx::query_scalar(
        "SELECT check_id FROM prowler_scan_findings
         WHERE workspace_id = $1 AND scan_id = $2
         ORDER BY finding_index ASC",
    )
    .bind(&workspace)
    .bind(scan_id.parse::<i64>().unwrap())
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(finding_checks.len(), 2);

    // Place a legal hold on finding 2's check so finding 1 is tombstoned alone first.
    let (st, hold_p2) = send_json(
        &app,
        Method::POST,
        "/api/retention/legal-holds",
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "w2-12-hold-p2",
            "evidenceClass": "connector_receipts",
            "recordId": finding_checks[1],
            "title": "Hold sibling Prowler finding",
            "reason": "Preserve shared scan until sibling expires",
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{hold_p2}");
    let hold_p2_id = hold_p2["hold"]["id"].as_str().unwrap().to_owned();

    sqlx::query(
        "UPDATE checks SET retention_due_at = '2025-01-02T00:00:00Z'
         WHERE workspace_id = $1 AND id = ANY($2)",
    )
    .bind(&workspace)
    .bind(&finding_checks)
    .execute(&pool)
    .await
    .unwrap();

    // Run 1: finding 1 deleted, sibling finding 2 held -> raw scan payload MUST stay intact!
    let (st, p_run1) = send_json(
        &app,
        Method::POST,
        "/api/retention/run",
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "w2-12-prowler-run-1",
            "evidenceClass": "connector_receipts",
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{p_run1}");
    assert_eq!(p_run1["deletedCount"], 1, "{p_run1}");
    assert!(
        store.read(&prowler_sha).await.is_ok(),
        "shared Prowler scan payload must survive while sibling finding is still active"
    );
    let (st, _, dl_ok) = raw_request(
        &app,
        Method::GET,
        &format!("/api/prowler-imports/{scan_id}/source"),
        &operator,
        None,
        Vec::new(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(dl_ok, prowler_bytes);

    // Release hold on sibling finding 2 -> Run 2 tombstones last finding AND unlinks raw scan blob!
    let (st, _) = send_json(
        &app,
        Method::POST,
        &format!("/api/retention/legal-holds/{hold_p2_id}/release"),
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "w2-12-rel-p2",
            "reason": "Sibling hold released",
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    let (st, p_run2) = send_json(
        &app,
        Method::POST,
        "/api/retention/run",
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "w2-12-prowler-run-2",
            "evidenceClass": "connector_receipts",
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{p_run2}");
    assert_eq!(p_run2["deletedCount"], 1, "{p_run2}");
    assert!(
        store.read(&prowler_sha).await.is_err(),
        "raw Prowler scan payload must be unlinked once last sibling finding is tombstoned"
    );

    // Download and re-import of tombstoned Prowler scan both return 409 evidence_tombstoned!
    let (st, dl_tomb) = send_json(
        &app,
        Method::GET,
        &format!("/api/prowler-imports/{scan_id}/source"),
        &operator,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::CONFLICT, "{dl_tomb}");
    assert_eq!(dl_tomb["error"], "evidence_tombstoned");

    let (st, _, reimp_body) = raw_request(
        &app,
        Method::POST,
        "/api/prowler-imports?fileName=scan.ocsf.json",
        &operator,
        Some("application/json"),
        prowler_bytes,
    )
    .await;
    let reimp: Value = serde_json::from_slice(&reimp_body).unwrap();
    assert_eq!(st, StatusCode::CONFLICT, "{reimp}");
    assert_eq!(reimp["error"], "evidence_tombstoned");
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn w2_356_14_and_16_cross_references_and_full_request_id_replay_matrix() {
    let _job_guard = JOB_RUN_ONCE_GUARD.read().await;
    let pool = test_pool().await;
    let (_dir, _store, app) = build_signed_app(pool.clone());
    let workspace = access::random_token().unwrap();
    let operator = sign_in_as(&pool, &app, &workspace, "operator", Role::Operator, &[]).await;
    let auditor = sign_in_as(&pool, &app, &workspace, "auditor", Role::Reviewer, &[]).await;

    // --- Part A: 356-14 across all 6 cross-reference surfaces ---
    let ctrl_id = create_control(
        &app,
        &workspace,
        "operator",
        &operator,
        "w2-14-ctrl",
        "CC9.1 Cross-Ref",
    )
    .await;
    let doc_unred = upload_document(
        &app,
        &workspace,
        "operator",
        &operator,
        "w2-14-doc-unred",
        "SecretUnredactedDoc",
        "unredacted-secret.pdf",
        "application/pdf",
        format!("%PDF-1.7 unred {workspace}").as_bytes(),
    )
    .await;
    let doc_red_orig = format!("Approver: crossref.secret@example.com\n{workspace}").into_bytes();
    let doc_red = upload_document(
        &app,
        &workspace,
        "operator",
        &operator,
        "w2-14-doc-red",
        "RedactedCrossRefDoc",
        "original-secret-name.txt",
        "text/plain",
        &doc_red_orig,
    )
    .await;
    let (st, doc_red_created) = send_json(
        &app,
        Method::POST,
        &format!("/api/documents/{doc_red}/versions/1/redactions/text"),
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "w2-14-doc-red-1",
            "redactedFields": ["email"],
            "redactTerms": ["crossref.secret@example.com"],
            "reason": "Mask cross-ref document",
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{doc_red_created}");
    let doc_red_digest = doc_red_created["redaction"]["redactedDigest"]
        .as_str()
        .unwrap()
        .to_owned();
    let doc_red_filename = doc_red_created["redaction"]["redactedFileName"]
        .as_str()
        .unwrap()
        .to_owned();

    // Checks: one restricted & unredacted, one restricted & redacted title, one withdrawn.
    sqlx::query(
        "INSERT INTO checks (workspace_id, id, title, description, repository, checked_at, status, rule)
         VALUES
           ($1, 'chk-w2-14-unred', 'SECRET_UNRED_CHECK_TITLE', 'Desc', 'acme/sec', '2026-01-12T00:00:00Z', 'failed', 'okta.admin-mfa'),
           ($1, 'chk-w2-14-red', 'SECRET_BEFORE_REDACT_TITLE', 'Desc', 'acme/sec', '2026-01-12T00:00:00Z', 'failed', 'okta.admin-mfa'),
           ($1, 'chk-w2-14-wd', 'SECRET_WITHDRAWN_TITLE', 'Desc', 'acme/sec', '2026-01-12T00:00:00Z', 'failed', 'okta.admin-mfa')",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();
    let d_unred = fetch_check_revision_digest(&app, &operator, "chk-w2-14-unred").await;
    let d_red = fetch_check_revision_digest(&app, &operator, "chk-w2-14-red").await;
    let d_wd = fetch_check_revision_digest(&app, &operator, "chk-w2-14-wd").await;

    let (st, chk_red_created) = send_json(
        &app,
        Method::POST,
        &format!("/api/checks/chk-w2-14-red/revisions/{d_red}/redactions"),
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "w2-14-chk-red-1",
            "redactedFields": ["title"],
            "reason": "Mask check title for cross-ref",
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{chk_red_created}");

    // Create an exception-eligible failed GitHub PR check (`chk_exc_unred`) inside the engagement
    // period so `POST /api/checks/{id}/exceptions` succeeds cleanly.
    let chk_exc_unred = {
        use std::num::NonZeroU64;
        let snapshot = serde_json::from_value(json!({
            "authorId": 1,
            "mergedAt": "2026-01-12T12:00:00Z",
            "headSha": "efefefefefefefefefefefefefefefefefefefef",
            "reviewsComplete": true,
            "dismissalHistoryComplete": true,
            "reviews": [],
            "dismissals": []
        }))
        .unwrap();
        let mut tx = pool.begin().await.unwrap();
        let captured = crate::github_store::store_capture(
            &mut tx,
            None,
            &workspace,
            &crate::github_transport::Repository {
                owner: "acme",
                name: "crossref-exc",
            },
            NonZeroU64::new(404).unwrap(),
            crate::github_transport::Capture {
                repository_id: Some(NonZeroU64::new(804).unwrap()),
                snapshot,
                review_failure: None,
                dismissal_failure: None,
            },
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
        captured.check_id
    };
    let d_exc_unred = fetch_check_revision_digest(&app, &operator, &chk_exc_unred).await;

    // Pin both documents to ctrl_id so the restricted engagement selects them directly as well as
    // through vendor/change/incident/nonconformity cross-references!
    let pin_unred = pin_document(
        &app,
        &workspace,
        "operator",
        &operator,
        &ctrl_id,
        &doc_unred,
        1,
        "w2-14-pin-unred",
    )
    .await;
    let pin_red = pin_document(
        &app,
        &workspace,
        "operator",
        &operator,
        &ctrl_id,
        &doc_red,
        1,
        "w2-14-pin-red",
    )
    .await;

    // Create restricted engagement (restricting BOTH document_versions & check_receipts).
    // Creating the engagement first records the canonical review_evidence_receipts rows cleanly.
    let (st, eng_resp) = send_json(
        &app,
        Method::POST,
        "/api/audit-engagements",
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "w2-14-eng",
            "title": "Restricted Cross-Ref Engagement",
            "periodFrom": "2026-01-01",
            "periodUntil": "2026-01-31",
            "accessStartsOn": "2026-01-01",
            "accessEndsOn": "2999-12-31",
            "reviewerMemberId": "auditor",
            "restrictedExportClasses": ["document_versions", "check_receipts"],
            "documentVersionSelections": [
                { "controlId": ctrl_id, "pinId": pin_unred },
                { "controlId": ctrl_id, "pinId": pin_red },
            ],
            "selections": [
                { "kind": "check", "checkId": "chk-w2-14-unred", "evidenceRevisionDigest": d_unred },
                { "kind": "check", "checkId": chk_exc_unred, "evidenceRevisionDigest": d_exc_unred },
                { "kind": "check", "checkId": "chk-w2-14-red", "evidenceRevisionDigest": d_red },
                { "kind": "check", "checkId": "chk-w2-14-wd", "evidenceRevisionDigest": d_wd },
            ],
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{eng_resp}");
    let eng_id = eng_resp["id"].as_str().unwrap().to_owned();
    release_engagement(&app, &workspace, "operator", &operator, &eng_id).await;

    // Seed applicability statement linking chk-w2-14-red and chk-w2-14-wd and bind to engagement.
    let ctrl_num: i64 = ctrl_id.parse().unwrap();
    let stmt_id: i64 = sqlx::query_scalar(
        "INSERT INTO program_applicability_statements
             (workspace_id, title, created_by_member_id, request_id)
         VALUES ($1, 'SoA Cross-Ref', 'operator', 'w2-14-soa')
         RETURNING id",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO applicability_statement_entries
             (workspace_id, statement_id, control_id, control_revision)
         VALUES ($1, $2, $3, 1)",
    )
    .bind(&workspace)
    .bind(stmt_id)
    .bind(ctrl_num)
    .execute(&pool)
    .await
    .unwrap();
    for (link_id, cid, dig) in [
        (1i64, "chk-w2-14-red", &d_red),
        (2i64, "chk-w2-14-wd", &d_wd),
    ] {
        sqlx::query(
            "INSERT INTO applicability_statement_receipt_links
                 (workspace_id, statement_id, control_id, link_id, check_id, evidence_revision_digest)
             VALUES ($1, $2, $3, $4, $5, $6)",
        )
        .bind(&workspace)
        .bind(stmt_id)
        .bind(ctrl_num)
        .bind(link_id)
        .bind(cid)
        .bind(dig)
        .execute(&pool)
        .await
        .unwrap();
    }
    sqlx::query(
        "INSERT INTO audit_engagement_applicability_statements
             (workspace_id, engagement_id, statement_id)
         VALUES ($1, $2, $3)",
    )
    .bind(&workspace)
    .bind(&eng_id)
    .bind(stmt_id)
    .execute(&pool)
    .await
    .unwrap();

    // Withdraw chk-w2-14-wd (and test 356-16 replay & mismatch right here!).
    let wd_chk_path =
        format!("/api/audit-engagements/{eng_id}/checks/chk-w2-14-wd/revisions/{d_wd}/withdraw");
    let wd_chk_body = json!({
        "workspaceId": workspace,
        "memberId": "operator",
        "requestId": "w2-16-wd-chk",
        "reason": "Withdrawn check",
    });
    let (st, wd_chk_1) = send_json(
        &app,
        Method::POST,
        &wd_chk_path,
        &operator,
        Some(wd_chk_body.clone()),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{wd_chk_1}");
    // Exact replay -> 200 OK
    let (st, wd_chk_replay) = send_json(
        &app,
        Method::POST,
        &wd_chk_path,
        &operator,
        Some(wd_chk_body),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{wd_chk_replay}");
    assert_eq!(wd_chk_replay["withdrawnAt"], wd_chk_1["withdrawnAt"]);
    // Mismatched payload with same requestId -> 409 request_id_reused
    let (st, wd_chk_mismatch) = send_json(
        &app,
        Method::POST,
        &wd_chk_path,
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "w2-16-wd-chk",
            "reason": "Different reason",
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CONFLICT, "{wd_chk_mismatch}");
    assert_eq!(wd_chk_mismatch["error"], "request_id_reused");

    // 1) Nonconformities (redacted check title substituted, unredacted check omitted, unredacted eff doc omitted)
    let seed_nc = |req: &str, check_id: &str, eff_doc: Option<&str>| {
        let pool = pool.clone();
        let workspace = workspace.clone();
        let eng_id = eng_id.clone();
        let req = req.to_owned();
        let check_id = check_id.to_owned();
        let eff_doc = eff_doc.map(str::to_owned);
        async move {
            let nc_id: i64 = sqlx::query_scalar(
                "INSERT INTO nonconformities
                     (workspace_id, source_kind, check_id, discovered_on, created_by_member_id, request_id, request_digest)
                 VALUES ($1, 'failed_check', $2, '2026-01-12', 'operator', $3, $4)
                 RETURNING id",
            )
            .bind(&workspace)
            .bind(&check_id)
            .bind(&req)
            .bind(vec![11u8; 32])
            .fetch_one(&pool)
            .await
            .unwrap();
            sqlx::query(
                "INSERT INTO nonconformity_revisions
                     (workspace_id, nonconformity_id, revision, title, description, severity,
                      owner_member_id, due_on, status, revised_by_member_id, request_id, request_digest)
                 VALUES ($1, $2, 1, $3, 'Desc', 'high', 'operator', '2030-01-01', 'open',
                         'operator', $4, $5)",
            )
            .bind(&workspace)
            .bind(nc_id)
            .bind(format!("NC {req}"))
            .bind(format!("{req}-rev"))
            .bind(vec![12u8; 32])
            .execute(&pool)
            .await
            .unwrap();
            if let Some(doc) = eff_doc {
                sqlx::query(
                    "INSERT INTO nonconformity_effectiveness_reviews
                         (workspace_id, nonconformity_id, nonconformity_revision, reviewed_owner_member_id,
                          reviewer_member_id, reviewed_on, outcome, notes, evidence_document_id,
                          evidence_document_version, request_id, request_digest)
                     VALUES ($1, $2, 1, 'operator', 'rev-op', '2026-01-15', 'effective', 'Checked', $3, 1, $4, $5)",
                )
                .bind(&workspace)
                .bind(nc_id)
                .bind(doc.parse::<i64>().unwrap())
                .bind(format!("{req}-eff"))
                .bind(vec![13u8; 32])
                .execute(&pool)
                .await
                .unwrap();
            }
            sqlx::query(
                "INSERT INTO audit_engagement_nonconformities
                     (workspace_id, engagement_id, nonconformity_id, nonconformity_revision)
                 VALUES ($1, $2, $3, 1)",
            )
            .bind(&workspace)
            .bind(&eng_id)
            .bind(nc_id)
            .execute(&pool)
            .await
            .unwrap();
            nc_id
        }
    };
    let nc_red = seed_nc("w2-14-nc-red", "chk-w2-14-red", Some(&doc_unred)).await;
    let nc_unred = seed_nc("w2-14-nc-unred", "chk-w2-14-unred", None).await;
    let nc_wd = seed_nc("w2-14-nc-wd", "chk-w2-14-wd", None).await;

    let (st, nc_red_view) = send_json(
        &app,
        Method::GET,
        &format!("/api/nonconformities/{nc_red}"),
        &auditor,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{nc_red_view}");
    assert_eq!(
        nc_red_view["nonconformity"]["checkSource"]["title"], "[REDACTED]",
        "redacted check title must be substituted on nonconformity read: {nc_red_view}"
    );
    assert!(
        !nc_red_view
            .to_string()
            .contains("SECRET_BEFORE_REDACT_TITLE"),
        "{nc_red_view}"
    );
    assert!(
        !nc_red_view.to_string().contains("SecretUnredactedDoc"),
        "restricted unredacted effectiveness review doc must be omitted: {nc_red_view}"
    );
    for (nc_id, forbidden) in [
        (nc_unred, "SECRET_UNRED_CHECK_TITLE"),
        (nc_wd, "SECRET_WITHDRAWN_TITLE"),
    ] {
        let (st, view) = send_json(
            &app,
            Method::GET,
            &format!("/api/nonconformities/{nc_id}"),
            &auditor,
            None,
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{view}");
        assert!(
            view["nonconformity"]["checkSource"].is_null(),
            "unredacted/withdrawn check source must be omitted: {view}"
        );
        assert!(!view.to_string().contains(forbidden), "{view}");
    }

    // 2) Vendors: restricted unredacted review doc omitted, redacted review doc substitutes filename.
    let (st, v_resp) = send_json(
        &app,
        Method::POST,
        "/api/vendors",
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "w2-14-vendor",
            "name": "CrossRef Vendor",
            "service": "Hosted service",
            "ownerMemberId": "operator",
            "dataShared": "personal",
            "processingRole": "processor",
            "country": "Ireland",
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{v_resp}");
    let vendor_id: i64 = v_resp["vendor"]["id"].as_str().unwrap().parse().unwrap();
    sqlx::query(
        "INSERT INTO vendor_reviews
             (workspace_id, vendor_id, vendor_revision, reviewed_on, reviewer_member_id,
              report_document_id, report_version, questionnaire_document_id, questionnaire_version,
              decision, decision_notes)
         VALUES ($1, $2, 1, '2026-01-10', 'operator', $3, 1, $4, 1, 'continue', 'Reviewed')",
    )
    .bind(&workspace)
    .bind(vendor_id)
    .bind(doc_unred.parse::<i64>().unwrap())
    .bind(doc_red.parse::<i64>().unwrap())
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO audit_engagement_vendors (workspace_id, engagement_id, vendor_id)
         VALUES ($1, $2, $3)",
    )
    .bind(&workspace)
    .bind(&eng_id)
    .bind(vendor_id)
    .execute(&pool)
    .await
    .unwrap();
    let (st, v_aud) = send_json(
        &app,
        Method::GET,
        &format!("/api/vendors/{vendor_id}"),
        &auditor,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{v_aud}");
    let v_str = v_aud.to_string();
    assert!(!v_str.contains("unredacted-secret.pdf"), "{v_aud}");
    assert!(!v_str.contains("original-secret-name.txt"), "{v_aud}");
    assert!(v_str.contains(&doc_red_filename), "{v_aud}");

    // 3) Change records: unredacted doc omitted, redacted doc substitutes filename & digest.
    let change_id: i64 = sqlx::query_scalar(
        "INSERT INTO change_records
             (workspace_id, title, category, change_type, state, requester_member_id, request_id, request_digest)
         VALUES ($1, 'CrossRef Change', 'cloud-console-and-iam', 'normal', 'draft', 'operator', 'w2-14-chg', $2)
         RETURNING id",
    )
    .bind(&workspace)
    .bind(vec![15u8; 32])
    .fetch_one(&pool)
    .await
    .unwrap();
    for doc in [&doc_unred, &doc_red] {
        sqlx::query(
            "INSERT INTO change_record_evidence_documents
                 (workspace_id, change_id, document_id, document_version, linked_by_member_id)
             VALUES ($1, $2, $3, 1, 'operator')",
        )
        .bind(&workspace)
        .bind(change_id)
        .bind(doc.parse::<i64>().unwrap())
        .execute(&pool)
        .await
        .unwrap();
    }
    sqlx::query(
        "INSERT INTO audit_engagement_changes (workspace_id, engagement_id, change_id)
         VALUES ($1, $2, $3)",
    )
    .bind(&workspace)
    .bind(&eng_id)
    .bind(change_id)
    .execute(&pool)
    .await
    .unwrap();
    let (st, chg_aud) = send_json(
        &app,
        Method::GET,
        &format!("/api/changes/{change_id}"),
        &auditor,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{chg_aud}");
    let chg_docs = chg_aud["evidenceDocuments"].as_array().unwrap();
    assert_eq!(chg_docs.len(), 1, "{chg_aud}");
    assert_eq!(chg_docs[0]["fileName"], doc_red_filename, "{chg_aud}");
    assert_eq!(chg_docs[0]["digest"], doc_red_digest, "{chg_aud}");

    // 4) Incidents: restricted unredacted linked doc omitted for reviewer.
    let (st, inc_resp) = send_json(
        &app,
        Method::POST,
        "/api/incidents",
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "w2-14-inc",
            "title": "CrossRef Incident",
            "description": "Incident description",
            "kind": "security",
            "severity": "medium",
            "detectedAt": "2026-01-10T00:00:00Z",
            "ownerMemberId": "operator",
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{inc_resp}");
    let inc_id: i64 = inc_resp["incident"]["id"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();
    for doc in [&doc_unred, &doc_red] {
        sqlx::query(
            "INSERT INTO incident_documents (workspace_id, incident_id, document_id)
             VALUES ($1, $2, $3)",
        )
        .bind(&workspace)
        .bind(inc_id)
        .bind(doc.parse::<i64>().unwrap())
        .execute(&pool)
        .await
        .unwrap();
    }
    sqlx::query(
        "INSERT INTO audit_engagement_incidents
             (workspace_id, engagement_id, incident_id, pinned_by_member_id)
         VALUES ($1, $2, $3, 'operator')",
    )
    .bind(&workspace)
    .bind(&eng_id)
    .bind(inc_id)
    .execute(&pool)
    .await
    .unwrap();
    let (st, inc_aud) = send_json(
        &app,
        Method::GET,
        &format!("/api/incidents/{inc_id}"),
        &auditor,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{inc_aud}");
    let inc_str = inc_aud.to_string();
    assert!(!inc_str.contains("SecretUnredactedDoc"), "{inc_aud}");
    assert!(inc_str.contains("RedactedCrossRefDoc"), "{inc_aud}");

    // 5) Check exceptions coverage: reviewer cannot inspect exceptions on unredacted/withdrawn checks.
    let (st, exc) = send_json(
        &app,
        Method::POST,
        &format!("/api/checks/{chk_exc_unred}/exceptions"),
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "w2-14-exc",
            "evidenceRevisionDigest": d_exc_unred,
            "ownerMemberId": "operator",
            "reasonCode": "RESIDUAL_RISK_WITHIN_APPETITE",
            "reason": "Scheduled fix",
            "expiresAt": (Utc::now() + chrono::Duration::days(30)).to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{exc}");
    let exc_id = exc["exception"]["id"].as_str().unwrap();
    for exc_path in [
        format!("/api/checks/{chk_exc_unred}/exceptions"),
        format!("/api/checks/{chk_exc_unred}/exceptions/earlier"),
        format!("/api/checks/{chk_exc_unred}/exceptions/{exc_id}/covered-runs"),
    ] {
        let (st, body) = send_json(&app, Method::GET, &exc_path, &auditor, None).await;
        assert!(
            st == StatusCode::FORBIDDEN || st == StatusCode::NOT_FOUND,
            "{exc_path} must fail closed for reviewer: {st} {body}"
        );
    }

    // 6) Applicability statement receiptLinks in handoff omits withdrawn check (`chk-w2-14-wd`).
    // First remove unredacted restriction blocks by redacting/withdrawing them so handoff export succeeds.
    let (st, _) = send_json(
        &app,
        Method::POST,
        &format!("/api/audit-engagements/{eng_id}/documents/{doc_unred}/versions/1/withdraw"),
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "reason": "Withdraw unredacted doc before export",
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    for (cid, dig, req) in [
        ("chk-w2-14-unred", d_unred.as_str(), "w2-14-unred-red"),
        (
            chk_exc_unred.as_str(),
            d_exc_unred.as_str(),
            "w2-14-exc-red",
        ),
    ] {
        let (st, resp) = send_json(
            &app,
            Method::POST,
            &format!("/api/checks/{cid}/revisions/{dig}/redactions"),
            &operator,
            Some(json!({
                "workspaceId": workspace,
                "memberId": "operator",
                "requestId": req,
                "redactedFields": ["title"],
                "reason": "Redact before export",
            })),
        )
        .await;
        assert_eq!(st, StatusCode::CREATED, "{cid}: {resp}");
    }
    let (st, zip_bytes) = send_bytes(
        &app,
        Method::POST,
        &format!("/api/audit-engagements/{eng_id}/export"),
        &operator,
        Some(json!({ "workspaceId": workspace, "memberId": "operator" })),
    )
    .await;
    assert_eq!(
        st,
        StatusCode::OK,
        "{}",
        String::from_utf8_lossy(&zip_bytes)
    );
    let handoff = read_zip_json(&zip_bytes, "handoff.json");
    let soa_text = handoff["statementReceiptLinks"].to_string();
    assert!(soa_text.contains("chk-w2-14-red"), "{soa_text}");
    assert!(
        !soa_text.contains("chk-w2-14-wd"),
        "withdrawn check must be omitted from statementReceiptLinks: {soa_text}"
    );

    // --- Part B: 356-16 requestId replay + 409 request_id_reused across remaining POSTs ---
    // 1) POST /api/retention/run replay succeeds (200) EVEN WHILE L1 advisory lock is held!
    let run_body = json!({
        "workspaceId": workspace,
        "memberId": "operator",
        "requestId": "w2-16-run-1",
        "evidenceClass": "uploaded_documents",
        "reason": "Replayable run",
    });
    let (st, run_1) = send_json(
        &app,
        Method::POST,
        "/api/retention/run",
        &operator,
        Some(run_body.clone()),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{run_1}");
    {
        let mut lock_tx = pool.begin().await.unwrap();
        let locked: bool = sqlx::query_scalar(
            "SELECT pg_try_advisory_xact_lock(hashtextextended('evidence-retention:' || $1, 0))",
        )
        .bind(&workspace)
        .fetch_one(&mut *lock_tx)
        .await
        .unwrap();
        assert!(locked);
        let (st, run_replay) = send_json(
            &app,
            Method::POST,
            "/api/retention/run",
            &operator,
            Some(run_body),
        )
        .await;
        assert_eq!(
            st,
            StatusCode::OK,
            "replaying completed retention run must succeed before L1: {run_replay}"
        );
        assert_eq!(run_replay["run"]["id"], run_1["run"]["id"]);
        let (st, run_mismatch) = send_json(
            &app,
            Method::POST,
            "/api/retention/run",
            &operator,
            Some(json!({
                "workspaceId": workspace,
                "memberId": "operator",
                "requestId": "w2-16-run-1",
                "evidenceClass": "connector_receipts",
                "reason": "Tampered class",
            })),
        )
        .await;
        assert_eq!(st, StatusCode::CONFLICT, "{run_mismatch}");
        assert_eq!(run_mismatch["error"], "request_id_reused");
        lock_tx.rollback().await.unwrap();
    }

    // 2) POST /api/retention/legal-holds (place_hold) replay (200) + mismatch (409),
    //    and POST /api/retention/legal-holds/{id}/release replay (200) + mismatch (409)
    let place_hold_body = json!({
        "workspaceId": workspace,
        "memberId": "operator",
        "requestId": "w2-16-hold-1",
        "evidenceClass": "uploaded_documents",
        "title": "Replay hold",
        "reason": "Hold reason",
    });
    let (st, h_resp) = send_json(
        &app,
        Method::POST,
        "/api/retention/legal-holds",
        &operator,
        Some(place_hold_body.clone()),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{h_resp}");
    let h_id = h_resp["hold"]["id"].as_str().unwrap();

    let (st, h_replay) = send_json(
        &app,
        Method::POST,
        "/api/retention/legal-holds",
        &operator,
        Some(place_hold_body),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{h_replay}");
    assert_eq!(h_replay["hold"]["id"], h_id);

    let (st, h_mismatch) = send_json(
        &app,
        Method::POST,
        "/api/retention/legal-holds",
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "w2-16-hold-1",
            "evidenceClass": "uploaded_documents",
            "title": "Modified hold title",
            "reason": "Hold reason",
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CONFLICT, "{h_mismatch}");
    assert_eq!(h_mismatch["error"], "request_id_reused");
    let rel_path = format!("/api/retention/legal-holds/{h_id}/release");
    let rel_body = json!({
        "workspaceId": workspace,
        "memberId": "operator",
        "requestId": "w2-16-rel-1",
        "reason": "Closed cleanly",
    });
    let (st, rel_1) = send_json(
        &app,
        Method::POST,
        &rel_path,
        &operator,
        Some(rel_body.clone()),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{rel_1}");
    let (st, rel_replay) =
        send_json(&app, Method::POST, &rel_path, &operator, Some(rel_body)).await;
    assert_eq!(st, StatusCode::OK, "{rel_replay}");
    assert_eq!(
        rel_replay["hold"]["releasedAt"],
        rel_1["hold"]["releasedAt"]
    );
    let (st, rel_mismatch) = send_json(
        &app,
        Method::POST,
        &rel_path,
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "w2-16-rel-1",
            "reason": "Different release reason",
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CONFLICT, "{rel_mismatch}");
    assert_eq!(rel_mismatch["error"], "request_id_reused");

    // 3) Redaction POSTs: mismatch checked BEFORE RedactionUnchanged & cross-endpoint reuse -> 409 request_id_reused,
    //    and exact replay STILL returns 200 OK even AFTER target is tombstoned!
    let (st, red_mismatch_before_unchanged) = send_json(
        &app,
        Method::POST,
        &format!("/api/documents/{doc_red}/versions/1/redactions/text"),
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "w2-14-doc-red-1",
            "redactedFields": ["email"],
            "redactTerms": ["absent-term-would-be-unchanged"],
            "reason": "Different term",
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CONFLICT, "{red_mismatch_before_unchanged}");
    assert_eq!(red_mismatch_before_unchanged["error"], "request_id_reused");

    // Cross-endpoint reuse of doc redaction requestId on check redaction endpoint -> 409 request_id_reused
    let (st, cross_ep_red) = send_json(
        &app,
        Method::POST,
        &format!("/api/checks/chk-w2-14-red/revisions/{d_red}/redactions"),
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "w2-14-doc-red-1",
            "redactedFields": ["repository"],
            "reason": "Cross endpoint reuse",
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CONFLICT, "{cross_ep_red}");
    assert_eq!(cross_ep_red["error"], "request_id_reused");

    // Tombstone doc_red after completing engagement & superseding ctrl_id rev 1, then replay exact original text redaction -> 200 OK!
    complete_engagement(&app, &workspace, "operator", &operator, &eng_id).await;
    revise_control(
        &app,
        &workspace,
        "operator",
        &operator,
        &ctrl_id,
        1,
        "w2-16-ctrl-rev2",
        "CC9.1 Cross-Ref",
    )
    .await;
    let (st, _) = send_json(
        &app,
        Method::PUT,
        "/api/retention/rules/uploaded_documents",
        &operator,
        Some(json!({ "workspaceId": workspace, "memberId": "operator", "retentionDays": 1 })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    sqlx::query(
        "UPDATE evidence_document_versions
         SET uploaded_at = '2025-01-01T00:00:00Z', retention_due_at = '2025-01-02T00:00:00Z'
         WHERE workspace_id = $1 AND document_id = $2",
    )
    .bind(&workspace)
    .bind(doc_red.parse::<i64>().unwrap())
    .execute(&pool)
    .await
    .unwrap();
    let (st, tomb_run) = send_json(
        &app,
        Method::POST,
        "/api/retention/run",
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "w2-16-tomb-doc-red",
            "evidenceClass": "uploaded_documents",
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{tomb_run}");
    assert_eq!(tomb_run["deletedCount"], 1, "{tomb_run}");

    let (st, replay_after_tomb) = send_json(
        &app,
        Method::POST,
        &format!("/api/documents/{doc_red}/versions/1/redactions/text"),
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "w2-14-doc-red-1",
            "redactedFields": ["email"],
            "redactTerms": ["crossref.secret@example.com"],
            "reason": "Mask cross-ref document",
        })),
    )
    .await;
    assert_eq!(
        st,
        StatusCode::OK,
        "exact redaction replay must return 200 even after target is tombstoned: {replay_after_tomb}"
    );
    assert_eq!(
        replay_after_tomb["redaction"]["id"],
        doc_red_created["redaction"]["id"]
    );

    // 4) File-copy redaction POST (/api/documents/{id}/versions/{version}/redactions):
    //    exact replay (200), mismatch -> 409 request_id_reused, and exact replay after tombstone -> 200!
    let file_red_doc = upload_document(
        &app,
        &workspace,
        "operator",
        &operator,
        "g2-file-red-doc",
        "FileRedReplayDoc",
        "orig.pdf",
        "application/pdf",
        PDF_ORIGINAL,
    )
    .await;
    let file_red_uri = format!(
        "/api/documents/{file_red_doc}/versions/1/redactions?workspaceId={workspace}&memberId=operator\
         &requestId=g2-file-red-1&fileName=clean.pdf&sha256={}&redactedFields=email\
         &reason=Mask%20email",
        sha256_prefixed_bytes(PDF_REDACTED)
    );
    let (st, _, body) = raw_request(
        &app,
        Method::POST,
        &file_red_uri,
        &operator,
        Some("application/pdf"),
        PDF_REDACTED.to_vec(),
    )
    .await;
    let file_red_created: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(st, StatusCode::CREATED, "{file_red_created}");

    let (st, _, body) = raw_request(
        &app,
        Method::POST,
        &file_red_uri,
        &operator,
        Some("application/pdf"),
        PDF_REDACTED.to_vec(),
    )
    .await;
    let file_red_replay: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(st, StatusCode::OK, "{file_red_replay}");
    assert_eq!(
        file_red_replay["redaction"]["id"],
        file_red_created["redaction"]["id"]
    );

    // Mismatched file-copy payload with same requestId -> 409 request_id_reused.
    let file_red_mismatch_uri = format!(
        "/api/documents/{file_red_doc}/versions/1/redactions?workspaceId={workspace}&memberId=operator\
         &requestId=g2-file-red-1&fileName=different.pdf&sha256={}&redactedFields=email\
         &reason=Mask%20email",
        sha256_prefixed_bytes(PDF_SECOND)
    );
    let (st, _, body) = raw_request(
        &app,
        Method::POST,
        &file_red_mismatch_uri,
        &operator,
        Some("application/pdf"),
        PDF_SECOND.to_vec(),
    )
    .await;
    let file_red_mismatch: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(st, StatusCode::CONFLICT, "{file_red_mismatch}");
    assert_eq!(file_red_mismatch["error"], "request_id_reused");

    // Tombstone file_red_doc, then verify exact file-copy replay STILL returns 200 OK while
    // mismatched requestId returns 409 request_id_reused (checked ahead of evidence_tombstoned).
    sqlx::query(
        "UPDATE evidence_document_versions
         SET uploaded_at = '2025-01-01T00:00:00Z', retention_due_at = '2025-01-02T00:00:00Z'
         WHERE workspace_id = $1 AND document_id = $2",
    )
    .bind(&workspace)
    .bind(file_red_doc.parse::<i64>().unwrap())
    .execute(&pool)
    .await
    .unwrap();
    let (st, tomb_file_run) = send_json(
        &app,
        Method::POST,
        "/api/retention/run",
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "g2-tomb-file-red-doc",
            "evidenceClass": "uploaded_documents",
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{tomb_file_run}");
    assert_eq!(tomb_file_run["deletedCount"], 1, "{tomb_file_run}");

    let (st, _, body) = raw_request(
        &app,
        Method::POST,
        &file_red_uri,
        &operator,
        Some("application/pdf"),
        PDF_REDACTED.to_vec(),
    )
    .await;
    let file_red_post_tomb_replay: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(st, StatusCode::OK, "{file_red_post_tomb_replay}");
    assert_eq!(
        file_red_post_tomb_replay["redaction"]["id"],
        file_red_created["redaction"]["id"]
    );

    let (st, _, body) = raw_request(
        &app,
        Method::POST,
        &file_red_mismatch_uri,
        &operator,
        Some("application/pdf"),
        PDF_SECOND.to_vec(),
    )
    .await;
    let file_red_post_tomb_mismatch: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(st, StatusCode::CONFLICT, "{file_red_post_tomb_mismatch}");
    assert_eq!(file_red_post_tomb_mismatch["error"], "request_id_reused");
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn indirect_engagement_writers_reject_tombstoned_records_and_lock_for_share() {
    let _job_guard = JOB_RUN_ONCE_GUARD.read().await;
    let pool = test_pool().await;
    let (_dir, _store, app) = build_signed_app(pool.clone());
    let workspace = access::random_token().unwrap();
    let operator = sign_in_as(&pool, &app, &workspace, "operator", Role::Operator, &[]).await;
    let second_op = sign_in_as(&pool, &app, &workspace, "reviewer2", Role::Operator, &[]).await;

    // Seed a document and a check, plus a live document for control-pin candidate filtering.
    let doc_bytes = format!("%PDF-1.7 g2-indirect-tomb {workspace}").into_bytes();
    let tomb_doc = upload_document(
        &app,
        &workspace,
        "operator",
        &operator,
        "g2-ind-doc-tomb",
        "IndirectTombDoc",
        "ind-tomb.pdf",
        "application/pdf",
        &doc_bytes,
    )
    .await;
    let tomb_doc_id = tomb_doc.parse::<i64>().unwrap();
    let live_doc = upload_document(
        &app,
        &workspace,
        "operator",
        &operator,
        "g2-ind-doc-live",
        "IndirectLiveDoc",
        "ind-live.pdf",
        "application/pdf",
        PDF_SECOND,
    )
    .await;
    let live_doc_id = live_doc.parse::<i64>().unwrap();

    insert_check_with_observation(
        &pool,
        &workspace,
        "chk-g2-tomb",
        "2025-01-01T00:00:00Z",
        "Indirect check to be tombstoned",
    )
    .await;
    insert_check_with_observation(
        &pool,
        &workspace,
        "chk-g2-live",
        "2026-01-12T00:00:00Z",
        "Live check for engagement base",
    )
    .await;
    let live_check_digest = fetch_check_revision_digest(&app, &operator, "chk-g2-live").await;
    let tomb_check_digest = fetch_check_revision_digest(&app, &operator, "chk-g2-tomb").await;

    // Create a control, pin tomb_doc on rev 1, revise control to rev 2 so tomb_doc can be
    // tombstoned while leaving a historical pin row for candidates.rs to filter out.
    let ctrl_id = create_control(
        &app,
        &workspace,
        "operator",
        &operator,
        "g2-ind-ctrl",
        "CC8.1 Indirect Check",
    )
    .await;
    let _tomb_pin = pin_document(
        &app,
        &workspace,
        "operator",
        &operator,
        &ctrl_id,
        &tomb_doc,
        1,
        "g2-ind-pin-tomb",
    )
    .await;
    revise_control(
        &app,
        &workspace,
        "operator",
        &operator,
        &ctrl_id,
        1,
        "g2-ind-ctrl-rev2",
        "CC8.1 Indirect Check",
    )
    .await;

    // Create a vendor, a vendor review pointing to tomb_doc, a nonconformity linked to chk-g2-tomb,
    // and an applicability statement with a receipt link to chk-g2-tomb BEFORE tombstoning.
    let (st, vendor_resp) = send_json(
        &app,
        Method::POST,
        "/api/vendors",
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "g2-ind-vendor",
            "name": "Indirect Vendor",
            "service": "Hosted DB",
            "ownerMemberId": "operator",
            "dataShared": "personal",
            "processingRole": "processor",
            "country": "Ireland",
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{vendor_resp}");
    let vendor_id = vendor_resp["vendor"]["id"].as_str().unwrap().to_owned();
    sqlx::query(
        "INSERT INTO vendor_reviews
             (workspace_id, vendor_id, vendor_revision, reviewed_on, reviewer_member_id,
              report_document_id, report_version, decision, decision_notes)
         VALUES ($1, $2, 1, '2026-01-10', 'operator', $3, 1, 'continue', 'Reviewed')",
    )
    .bind(&workspace)
    .bind(vendor_id.parse::<i64>().unwrap())
    .bind(tomb_doc_id)
    .execute(&pool)
    .await
    .unwrap();

    let nc_id: i64 = sqlx::query_scalar(
        "INSERT INTO nonconformities
             (workspace_id, source_kind, check_id, discovered_on, created_by_member_id,
              request_id, request_digest)
         VALUES ($1, 'failed_check', 'chk-g2-tomb', '2026-01-12', 'operator', 'g2-ind-nc', $2)
         RETURNING id",
    )
    .bind(&workspace)
    .bind(vec![11u8; 32])
    .fetch_one(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO nonconformity_revisions
             (workspace_id, nonconformity_id, revision, title, description, severity,
              owner_member_id, due_on, status, corrective_action, revised_by_member_id,
              request_id, request_digest)
         VALUES ($1, $2, 1, 'Indirect NC', 'Desc', 'high', 'operator', '2030-01-01', 'open',
                 'Apply fix', 'operator', 'g2-ind-ncrev', $3)",
    )
    .bind(&workspace)
    .bind(nc_id)
    .bind(vec![12u8; 32])
    .execute(&pool)
    .await
    .unwrap();

    let stmt_id: i64 = sqlx::query_scalar(
        "INSERT INTO program_applicability_statements
             (workspace_id, title, created_by_member_id, request_id)
         VALUES ($1, 'Indirect SoA', 'operator', 'g2-ind-soa')
         RETURNING id",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO applicability_statement_entries
             (workspace_id, statement_id, control_id, control_revision)
         VALUES ($1, $2, $3, 1)",
    )
    .bind(&workspace)
    .bind(stmt_id)
    .bind(ctrl_id.parse::<i64>().unwrap())
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO review_evidence_receipts (workspace_id, check_id, evidence_revision_digest, evidence)
         VALUES ($1, 'chk-g2-tomb', $2, '{\"id\":\"chk-g2-tomb\"}'::jsonb)
         ON CONFLICT DO NOTHING",
    )
    .bind(&workspace)
    .bind(&tomb_check_digest)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO applicability_statement_receipt_links
             (workspace_id, statement_id, control_id, link_id, check_id, evidence_revision_digest)
         VALUES ($1, $2, $3, 1, 'chk-g2-tomb', $4)",
    )
    .bind(&workspace)
    .bind(stmt_id)
    .bind(ctrl_id.parse::<i64>().unwrap())
    .bind(&tomb_check_digest)
    .execute(&pool)
    .await
    .unwrap();

    // Create a base open engagement (on live check) for incident pin tests.
    let (st, eng_resp) = send_json(
        &app,
        Method::POST,
        "/api/audit-engagements",
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "g2-ind-eng-base",
            "title": "Indirect Base Engagement",
            "periodFrom": "2026-01-01",
            "periodUntil": "2026-01-31",
            "accessStartsOn": "2026-01-01",
            "accessEndsOn": "2999-12-31",
            "selections": [{
                "kind": "check",
                "checkId": "chk-g2-live",
                "evidenceRevisionDigest": live_check_digest,
            }],
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{eng_resp}");
    let base_eng_id = eng_resp["id"].as_str().unwrap().to_owned();

    // Tombstone tomb_doc:v1 and chk-g2-tomb via retention.
    for class in ["uploaded_documents", "connector_receipts"] {
        let (st, _) = send_json(
            &app,
            Method::PUT,
            &format!("/api/retention/rules/{class}"),
            &operator,
            Some(json!({
                "workspaceId": workspace,
                "memberId": "operator",
                "retentionDays": 1,
            })),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
    }
    sqlx::query(
        "UPDATE evidence_document_versions
         SET uploaded_at = '2025-01-01T00:00:00Z', retention_due_at = '2025-01-02T00:00:00Z'
         WHERE workspace_id = $1 AND document_id = $2",
    )
    .bind(&workspace)
    .bind(tomb_doc_id)
    .execute(&pool)
    .await
    .unwrap();
    let (st, run_tomb) = send_json(
        &app,
        Method::POST,
        "/api/retention/run",
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "g2-ind-tomb-run",
            "reason": "Tombstone indirect targets",
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{run_tomb}");
    assert_eq!(run_tomb["deletedCount"], 2, "{run_tomb}");

    // 1) GET /api/audit-engagements/evidence-candidates excludes tombstoned checks and doc versions.
    let (st, cands) = send_json(
        &app,
        Method::GET,
        "/api/audit-engagements/evidence-candidates",
        &operator,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{cands}");
    let cand_str = cands.to_string();
    assert!(cand_str.contains("chk-g2-live"), "{cands}");
    assert!(!cand_str.contains("chk-g2-tomb"), "{cands}");
    assert!(!cand_str.contains("IndirectTombDoc"), "{cands}");

    // 2) Indirect engagement attachments referencing tombstoned records return 409 evidence_tombstoned.
    for (req_id, extra) in [
        ("g2-ind-eng-vendor", json!({ "vendorIds": [vendor_id] })),
        (
            "g2-ind-eng-nc",
            json!({ "nonconformityIds": [nc_id.to_string()] }),
        ),
        (
            "g2-ind-eng-soa",
            json!({ "applicabilityStatementId": stmt_id.to_string() }),
        ),
    ] {
        let mut body = json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": req_id,
            "title": "Should Reject Tombstoned Indirect",
            "periodFrom": "2026-01-01",
            "periodUntil": "2026-01-31",
            "accessStartsOn": "2026-01-01",
            "accessEndsOn": "2999-12-31",
            "selections": [],
        });
        for (k, v) in extra.as_object().unwrap() {
            body[k] = v.clone();
        }
        let (st, resp) = send_json(
            &app,
            Method::POST,
            "/api/audit-engagements",
            &operator,
            Some(body),
        )
        .await;
        assert_eq!(st, StatusCode::CONFLICT, "{req_id}: {resp}");
        assert_eq!(resp["error"], "evidence_tombstoned", "{req_id}: {resp}");
    }

    // 3) Linking a tombstoned document version in incidents, vendor reviews, and nonconformity
    //    effectiveness reviews returns 409 evidence_tombstoned.
    let (st, inc_tomb_resp) = send_json(
        &app,
        Method::POST,
        "/api/incidents",
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "g2-ind-inc-tomb",
            "title": "Incident With Tombstoned Doc",
            "description": "Should reject tombstoned doc",
            "kind": "security",
            "severity": "medium",
            "detectedAt": "2026-01-10T00:00:00Z",
            "ownerMemberId": "operator",
            "linkedDocumentIds": [tomb_doc],
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CONFLICT, "{inc_tomb_resp}");
    assert_eq!(inc_tomb_resp["error"], "evidence_tombstoned");

    let (st, eff_tomb_resp) = send_json(
        &app,
        Method::POST,
        &format!("/api/nonconformities/{nc_id}/effectiveness-reviews"),
        &second_op,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "reviewer2",
            "requestId": "g2-ind-eff-tomb",
            "reviewedOn": "2026-01-15",
            "outcome": "effective",
            "notes": "Attempt to attach tombstoned doc",
            "evidenceDocumentId": tomb_doc,
            "evidenceDocumentVersion": 1,
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CONFLICT, "{eff_tomb_resp}");
    assert_eq!(eff_tomb_resp["error"], "evidence_tombstoned");

    // 4) Deterministic FOR SHARE vs FOR UPDATE test on POST /api/incidents/{id}/engagements:
    //    create an incident linked to live_doc, hold FOR UPDATE on live_doc:v1 in Tx1, spawn
    //    pin_engagement, prove via pg_locks that pin_engagement waits on Tx1's lock, then
    //    tombstone live_doc:v1 in Tx1 and commit -> pin_engagement returns 409 evidence_tombstoned!
    let (st, inc_live_resp) = send_json(
        &app,
        Method::POST,
        "/api/incidents",
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "g2-ind-inc-live",
            "title": "Incident For Lock Race",
            "description": "Linked to live_doc",
            "kind": "security",
            "severity": "medium",
            "detectedAt": "2026-01-10T00:00:00Z",
            "ownerMemberId": "operator",
            "linkedDocumentIds": [live_doc],
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{inc_live_resp}");
    let inc_live_id = inc_live_resp["incident"]["id"].as_str().unwrap().to_owned();

    let mut tx_lock = pool.begin().await.unwrap();
    let holder_pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *tx_lock)
        .await
        .unwrap();
    sqlx::query(
        "SELECT 1 FROM evidence_document_versions
         WHERE workspace_id = $1 AND document_id = $2 AND version = 1
         FOR UPDATE",
    )
    .bind(&workspace)
    .bind(live_doc_id)
    .fetch_one(&mut *tx_lock)
    .await
    .unwrap();

    let pin_app = app.clone();
    let pin_cookie = operator.clone();
    let pin_ws = workspace.clone();
    let pin_eng = base_eng_id.clone();
    let pin_inc = inc_live_id.clone();
    let pin_task = tokio::spawn(async move {
        send_json(
            &pin_app,
            Method::POST,
            &format!("/api/incidents/{pin_inc}/engagements"),
            &pin_cookie,
            Some(json!({
                "workspaceId": pin_ws,
                "memberId": "operator",
                "requestId": "g2-ind-pin-race",
                "engagementId": pin_eng,
                "redactRestrictedFields": true,
            })),
        )
        .await
    });

    assert!(
        wait_for_pg_blocker(&pool, holder_pid, &pin_task).await,
        "pin_engagement must block on FOR SHARE while retention holds FOR UPDATE on linked document version"
    );

    sqlx::query(
        "UPDATE evidence_document_versions
         SET tombstoned_at = statement_timestamp()
         WHERE workspace_id = $1 AND document_id = $2 AND version = 1",
    )
    .bind(&workspace)
    .bind(live_doc_id)
    .execute(&mut *tx_lock)
    .await
    .unwrap();
    tx_lock.commit().await.unwrap();

    let (st, pin_race_resp) = pin_task.await.unwrap();
    assert_eq!(st, StatusCode::CONFLICT, "{pin_race_resp}");
    assert_eq!(pin_race_resp["error"], "evidence_tombstoned");
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn b75c_356_43_remediation_tasks_survive_tombstoning_and_open_tasks_hold_checks() {
    use crate::{
        connector_contract::{
            CheckResult, Collection, CollectionRun, Coverage, Observation, Outcome, Target,
            store as contract,
        },
        slack_connector::rules::ADMINS_TWO_FACTOR,
    };

    let _job_guard = JOB_RUN_ONCE_GUARD.read().await;
    let pool = test_pool().await;
    let (_dir, store, app) = build_signed_app(pool.clone());
    let workspace = access::random_token().unwrap();
    let operator = sign_in_as(&pool, &app, &workspace, "operator", Role::Operator, &[]).await;

    let record_check = |target_id: &'static str, finished: &str, outcome: Outcome| {
        let pool = pool.clone();
        let workspace = workspace.clone();
        let finished = finished.parse::<DateTime<Utc>>().unwrap();
        async move {
            let result = CheckResult::new(
                Collection {
                    rule: ADMINS_TWO_FACTOR,
                    target: Target {
                        id: target_id.to_owned(),
                        name: format!("Workspace {target_id}"),
                    },
                    run: CollectionRun {
                        requested_scope: vec![target_id.to_owned()],
                        window_from: None,
                        as_of: finished,
                        collector_version: "test-collector@1",
                        started_at: finished,
                        finished_at: finished,
                    },
                    coverage: Coverage::complete(),
                },
                outcome,
                vec![Observation {
                    key: format!("{target_id}-{outcome:?}"),
                    label: "Observed setting".to_owned(),
                    detail: format!("Outcome: {}", outcome.as_str()),
                    source: target_id.to_owned(),
                    observed_at: finished,
                }],
                ADMINS_TWO_FACTOR.statement.to_owned(),
            );
            let mut tx = pool.begin().await.unwrap();
            let id = contract::record(&mut tx, &workspace, &result)
                .await
                .unwrap();
            tx.commit().await.unwrap();
            id
        }
    };

    let due_on = (Utc::now() + chrono::Duration::days(14))
        .format("%Y-%m-%d")
        .to_string();

    // Case A: failing check `fail_1` opens `t_fixed`, then passing check `pass_2` auto-closes it.
    // `fail_1` will be tombstoned while `pass_2` stays live.
    let fail_1 = record_check("T-CASE-A", "2025-01-01T10:00:00Z", Outcome::Failed).await;
    let (st, t_fixed_resp) = send_json(
        &app,
        Method::POST,
        "/api/remediations",
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "b75c-43-open-a",
            "sourceKind": "connector_check",
            "sourceId": fail_1,
            "ownerMemberId": "operator",
            "severity": "medium",
            "dueOn": due_on,
            "dueReason": "Fix within SLA",
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{t_fixed_resp}");
    let t_fixed_id = t_fixed_resp["id"].as_str().unwrap().to_owned();
    let pass_2 = record_check("T-CASE-A", "2025-01-02T10:00:00Z", Outcome::Passed).await;

    // Case B: failing check `fail_held` (under legal hold) opens `t_fixed_by_deleted_pass`, then
    // `pass_deleted` auto-closes it. `pass_deleted` will be tombstoned first while `fail_held` stays live.
    let fail_held = record_check("T-CASE-B", "2025-01-01T10:00:00Z", Outcome::Failed).await;
    let (st, t_pass_del_resp) = send_json(
        &app,
        Method::POST,
        "/api/remediations",
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "b75c-43-open-b",
            "sourceKind": "connector_check",
            "sourceId": fail_held,
            "ownerMemberId": "operator",
            "severity": "medium",
            "dueOn": due_on,
            "dueReason": "Fix within SLA",
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{t_pass_del_resp}");
    let t_pass_del_id = t_pass_del_resp["id"].as_str().unwrap().to_owned();
    let pass_deleted = record_check("T-CASE-B", "2025-01-02T10:00:00Z", Outcome::Passed).await;

    let (st, hold_resp) = send_json(
        &app,
        Method::POST,
        "/api/retention/legal-holds",
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "b75c-43-hold-fail-b",
            "evidenceClass": "connector_receipts",
            "recordId": fail_held,
            "title": "Hold Case B Failure",
            "reason": "Force proving pass to expire first",
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{hold_resp}");

    // Case C: unfixed failing check `fail_open` opens `t_open` with no passing check.
    let fail_open = record_check("T-CASE-C", "2025-01-01T10:00:00Z", Outcome::Failed).await;
    let (st, t_open_resp) = send_json(
        &app,
        Method::POST,
        "/api/remediations",
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "b75c-43-open-c",
            "sourceKind": "connector_check",
            "sourceId": fail_open,
            "ownerMemberId": "operator",
            "severity": "high",
            "dueOn": due_on,
            "dueReason": "Open issue must hold check",
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{t_open_resp}");
    let t_open_id = t_open_resp["id"].as_str().unwrap().to_owned();

    // Confirm both auto-closed tasks start with NULL proof_check_id & verified_at in Postgres.
    let pre_persisted: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM remediation_tasks
         WHERE workspace_id = $1 AND id = ANY($2)
           AND (proof_check_id IS NOT NULL OR verified_at IS NOT NULL)",
    )
    .bind(&workspace)
    .bind(vec![
        t_fixed_id.parse::<i64>().unwrap(),
        t_pass_del_id.parse::<i64>().unwrap(),
    ])
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(pre_persisted, 0);

    // Backdate due_on on all three tasks into the past so any open (or resurrected!) task shows
    // up in Needs attention (`overdueRemediations`) and My work (`overdue`).
    sqlx::query(
        "UPDATE remediation_tasks
         SET due_on = '2025-01-15'
         WHERE workspace_id = $1 AND id = ANY($2)",
    )
    .bind(&workspace)
    .bind(vec![
        t_fixed_id.parse::<i64>().unwrap(),
        t_pass_del_id.parse::<i64>().unwrap(),
        t_open_id.parse::<i64>().unwrap(),
    ])
    .execute(&pool)
    .await
    .unwrap();

    // Configure 1-day retention on connector_receipts and keep `pass_2` future-dated so ONLY
    // `fail_1`, `fail_held`, `pass_deleted`, and `fail_open` are due.
    let (st, rule_resp) = send_json(
        &app,
        Method::PUT,
        "/api/retention/rules/connector_receipts",
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "retentionDays": 1,
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{rule_resp}");
    sqlx::query(
        "UPDATE checks
         SET retention_due_at = '2099-01-01T00:00:00Z'
         WHERE workspace_id = $1 AND id = $2",
    )
    .bind(&workspace)
    .bind(&pass_2)
    .execute(&pool)
    .await
    .unwrap();

    // Preview must show `fail_1` and `pass_deleted` eligible, and `fail_open` held by open_remediation.
    let (st, preview) = send_json(
        &app,
        Method::GET,
        "/api/retention/preview?evidenceClass=connector_receipts",
        &operator,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{preview}");
    let eligible_ids: Vec<&str> = preview["eligible"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|item| item["recordId"].as_str())
        .collect();
    assert!(
        eligible_ids.contains(&fail_1.as_str()) && eligible_ids.contains(&pass_deleted.as_str()),
        "expected fail_1 and pass_deleted eligible: {preview}"
    );
    let fail_open_held = preview["held"]
        .as_array()
        .unwrap()
        .iter()
        .find(|item| item["recordId"] == fail_open)
        .expect("fail_open must be held in retention preview");
    let open_blocker = fail_open_held["blockers"]
        .as_array()
        .unwrap()
        .iter()
        .find(|b| b["kind"] == "open_remediation")
        .expect("fail_open must carry an open_remediation blocker");
    assert_eq!(open_blocker["id"], t_open_id);
    assert_eq!(
        open_blocker["reason"],
        "Referenced by an open remediation task"
    );

    // Run through the scheduled retention job engine.
    let outcome = execute_retention_run(
        &pool,
        Some(&store),
        ExecuteRunParams {
            workspace_id: &workspace,
            actor_member_id: SYSTEM_RETENTION_ACTOR,
            trigger: DeletionTrigger::Schedule,
            evidence_class: Some(EvidenceRetentionClass::ConnectorReceipts),
            reason: None,
            request_id: None,
            request_digest: None,
        },
    )
    .await
    .unwrap();
    assert_eq!(outcome.deleted_count, 2);
    assert_eq!(outcome.held_count, 2);

    // Verify `connector_check_records` deleted for `fail_1` and `pass_deleted`, preserved for `fail_open`.
    let remaining_deleted_recs: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM connector_check_records
         WHERE workspace_id = $1 AND check_id = ANY($2)",
    )
    .bind(&workspace)
    .bind(vec![fail_1.clone(), pass_deleted.clone()])
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(remaining_deleted_recs, 0);

    // Verify persisted `(proof_check_id, verified_at)` with `verified_by IS NULL` on both fixed tasks.
    type PersistedTaskRow = (i64, Option<String>, Option<DateTime<Utc>>, Option<String>);
    let persisted_rows: Vec<PersistedTaskRow> = sqlx::query_as(
        "SELECT id, proof_check_id, verified_at, verified_by
         FROM remediation_tasks
         WHERE workspace_id = $1 AND id = ANY($2)
         ORDER BY id ASC",
    )
    .bind(&workspace)
    .bind(vec![
        t_fixed_id.parse::<i64>().unwrap(),
        t_pass_del_id.parse::<i64>().unwrap(),
    ])
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(persisted_rows.len(), 2);
    assert_eq!(persisted_rows[0].1.as_deref(), Some(pass_2.as_str()));
    assert!(persisted_rows[0].2.is_some());
    assert!(persisted_rows[0].3.is_none());
    assert_eq!(persisted_rows[1].1.as_deref(), Some(pass_deleted.as_str()));
    assert!(persisted_rows[1].2.is_some());
    assert!(persisted_rows[1].3.is_none());

    // 1. Needs attention: neither fixed task resurrected; `t_open` stays in overdueRemediations.
    let (st, needs_attention) = send_json(
        &app,
        Method::GET,
        "/api/workspace/readiness/needs-attention",
        &operator,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{needs_attention}");
    let overdue_rem_ids: Vec<&str> = needs_attention["groups"]["overdueRemediations"]["rows"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|item| item["id"].as_str())
        .collect();
    assert!(
        !overdue_rem_ids.contains(&t_fixed_id.as_str()),
        "{needs_attention}"
    );
    assert!(
        !overdue_rem_ids.contains(&t_pass_del_id.as_str()),
        "{needs_attention}"
    );
    assert!(
        overdue_rem_ids.contains(&t_open_id.as_str()),
        "{needs_attention}"
    );

    // 2. My work: neither fixed task resurrected; `t_open` stays open; and `fail_held` (already
    //    proven fixed by tombstoned `pass_deleted`) must NOT reappear as an unhandled `failed_check`.
    let (st, my_work) = send_json(&app, Method::GET, "/api/my-work", &operator, None).await;
    assert_eq!(st, StatusCode::OK, "{my_work}");
    let mut my_work_rem_ids = Vec::new();
    let mut my_work_failed_check_ids = Vec::new();
    for bucket in ["overdue", "dueSoon", "upcoming", "waiting", "noDate"] {
        if let Some(items) = my_work["groups"][bucket]["items"].as_array() {
            for item in items {
                if item["kind"] == "remediation_task"
                    && let Some(id) = item["id"].as_str()
                {
                    my_work_rem_ids.push(id.to_owned());
                } else if item["kind"] == "failed_check"
                    && let Some(check_id) = item["checkId"].as_str()
                {
                    my_work_failed_check_ids.push(check_id.to_owned());
                }
            }
        }
    }
    assert!(!my_work_rem_ids.contains(&t_fixed_id), "{my_work}");
    assert!(!my_work_rem_ids.contains(&t_pass_del_id), "{my_work}");
    assert!(my_work_rem_ids.contains(&t_open_id), "{my_work}");
    assert!(
        !my_work_failed_check_ids.contains(&fail_held),
        "live failing check whose proving pass was tombstoned must not resurface as failed_check: {my_work}"
    );

    // 3. Remediation tasks list: fixed tasks remain `verified`/`run` with proofCheckId + verifiedAt;
    //    `t_open` remains `open` and its check is still readable (200 OK).
    let (st, rem_list) = send_json(&app, Method::GET, "/api/remediations", &operator, None).await;
    assert_eq!(st, StatusCode::OK, "{rem_list}");
    let tasks = rem_list["tasks"].as_array().unwrap();
    for (task_id, expected_proof) in [(&t_fixed_id, &pass_2), (&t_pass_del_id, &pass_deleted)] {
        let task = tasks
            .iter()
            .find(|t| t["id"] == task_id.as_str())
            .expect("fixed task must remain in /api/remediations");
        assert_eq!(task["status"], "verified", "{task}");
        assert_eq!(task["closedBy"], "run", "{task}");
        assert_eq!(task["proofCheckId"], expected_proof.as_str(), "{task}");
        assert!(task["verifiedAt"].is_string(), "{task}");
        assert_eq!(task["overdue"], false, "{task}");
    }
    let open_task = tasks
        .iter()
        .find(|t| t["id"] == t_open_id.as_str())
        .expect("open task must remain in /api/remediations");
    assert_eq!(open_task["status"], "open", "{open_task}");

    let (st, check_resp) = send_json(
        &app,
        Method::GET,
        &format!("/api/checks/{fail_open}"),
        &operator,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{check_resp}");

    // Opening a new remediation task on a tombstoned check is refused cleanly.
    let (st, tomb_open_resp) = send_json(
        &app,
        Method::POST,
        "/api/remediations",
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "b75c-43-open-tombstoned",
            "sourceKind": "connector_check",
            "sourceId": fail_1,
            "ownerMemberId": "operator",
            "severity": "medium",
            "dueOn": due_on,
            "dueReason": "Should fail on tombstoned check",
        })),
    )
    .await;
    assert_eq!(st, StatusCode::NOT_FOUND, "{tomb_open_resp}");

    // Opening a new remediation task on `fail_held` (live under hold, but already proven fixed by
    // the now-tombstoned `pass_deleted`) must also be refused with 409 remediation_not_eligible.
    let (st, settled_open_resp) = send_json(
        &app,
        Method::POST,
        "/api/remediations",
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "b75c-43-open-settled-held",
            "sourceKind": "connector_check",
            "sourceId": fail_held,
            "ownerMemberId": "operator",
            "severity": "medium",
            "dueOn": due_on,
            "dueReason": "Already fixed by tombstoned pass_deleted",
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CONFLICT, "{settled_open_resp}");
    assert_eq!(
        settled_open_resp["error"], "remediation_not_eligible",
        "{settled_open_resp}"
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn b75c_356_44_check_redaction_locks_against_retention_and_dsr_erasure() {
    let _job_guard = JOB_RUN_ONCE_GUARD.read().await;
    let pool = test_pool().await;
    let (_dir, store, app) = build_signed_app(pool.clone());
    let workspace = access::random_token().unwrap();
    let operator = sign_in_as(&pool, &app, &workspace, "operator", Role::Operator, &[]).await;

    insert_check_with_observation(
        &pool,
        &workspace,
        "b75c-44-chk-ret",
        "2025-01-01T10:00:00Z",
        "alice@contoso.example",
    )
    .await;
    insert_check_with_observation(
        &pool,
        &workspace,
        "b75c-44-chk-dsr",
        "2025-01-01T11:00:00Z",
        "bob@contoso.example",
    )
    .await;

    // Fetch revision digests without saving a receipt on `b75c-44-chk-dsr` so we exercise BOTH the
    // existing-receipt path and the `reviews::save_receipt` path.
    let ret_digest = fetch_check_revision_digest(&app, &operator, "b75c-44-chk-ret").await;
    let dsr_digest = fetch_check_revision_digest(&app, &operator, "b75c-44-chk-dsr").await;
    // Save a receipt on `b75c-44-chk-ret` by running a review disposition or reading via check redaction?
    // Even simpler: save an explicit receipt row for `b75c-44-chk-ret` via `check_review_store::save_receipt`
    // while leaving `b75c-44-chk-dsr` with NO receipt row!
    let (st, ret_review) = send_json(
        &app,
        Method::GET,
        "/api/checks/b75c-44-chk-ret/review",
        &operator,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{ret_review}");

    // --- Scenario 1A: Retention run holds L2(X, CR) -> create_check_redaction waits via pg_locks ---
    let mut tx_ret = pool.begin().await.unwrap();
    let pid_ret: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *tx_ret)
        .await
        .unwrap();
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1, 0))")
        .bind(format!(
            "evidence-retention-lifecycle:{workspace}:connector_receipts"
        ))
        .execute(&mut *tx_ret)
        .await
        .unwrap();

    let red_app = app.clone();
    let red_cookie = operator.clone();
    let red_ws = workspace.clone();
    let red_digest = ret_digest.clone();
    let redact_task = tokio::spawn(async move {
        send_json(
            &red_app,
            Method::POST,
            &format!("/api/checks/b75c-44-chk-ret/revisions/{red_digest}/redactions"),
            &red_cookie,
            Some(json!({
                "workspaceId": red_ws,
                "memberId": "operator",
                "requestId": "b75c-44-red-ret",
                "redactedFields": ["repository", "observations.detail"],
                "reason": "Must fail with 409 when retention tombstones check",
            })),
        )
        .await
    });

    assert!(
        wait_for_pg_blocker(&pool, pid_ret, &redact_task).await,
        "create_check_redaction must acquire L2(S, CR) and wait behind retention L2(X, CR)"
    );

    // Tombstone the check inside Tx A and commit.
    let del_outcome = delete_record_to_tombstone(
        &mut tx_ret,
        DeleteRecordParams {
            workspace_id: &workspace,
            evidence_class: EvidenceRetentionClass::ConnectorReceipts,
            record_id: "b75c-44-chk-ret",
            actor_member_id: "operator",
            trigger: DeletionTrigger::Manual,
            reason: "Retention tombstoning during check redaction race",
            dsr_request_id: None,
            verify_due: false,
            check_blockers: false,
        },
    )
    .await
    .unwrap();
    assert!(matches!(del_outcome, DeleteRecordOutcome::Deleted(_)));
    tx_ret.commit().await.unwrap();

    let (st, red_resp) = redact_task.await.unwrap();
    assert_eq!(st, StatusCode::CONFLICT, "{red_resp}");
    assert_eq!(red_resp["error"], "evidence_tombstoned");

    let live_redactions: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM evidence_redactions
         WHERE workspace_id = $1 AND check_id = 'b75c-44-chk-ret' AND tombstoned_at IS NULL",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(live_redactions, 0);

    // --- Scenario 1B: Reverse direction — checks FOR SHARE held while DSR erasure runs ---
    let (st, dsr_resp) = send_json(
        &app,
        Method::POST,
        "/api/data-subject-requests",
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "b75c-44-dsr-create",
            "receivedOn": "2026-01-10",
            "intakeChannel": "email",
            "processingRole": "controller",
            "requesterType": "customer_user",
            "requestTypes": ["erasure"],
            "summary": "Art. 17 erasure check redaction race",
            "ownerMemberId": "operator",
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{dsr_resp}");
    let dsr_id = dsr_resp["request"]["id"].as_str().unwrap().to_owned();

    // Hold FOR UPDATE on `checks` for `b75c-44-chk-dsr` (matching DSR erasure's row lock without
    // holding L2, proving `create_check_redaction` ALSO locks `checks FOR SHARE`!).
    let mut tx_row = pool.begin().await.unwrap();
    let pid_row: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *tx_row)
        .await
        .unwrap();
    sqlx::query(
        "SELECT 1 FROM checks WHERE workspace_id = $1 AND id = 'b75c-44-chk-dsr' FOR UPDATE",
    )
    .bind(&workspace)
    .fetch_one(&mut *tx_row)
    .await
    .unwrap();

    let red_app2 = app.clone();
    let red_cookie2 = operator.clone();
    let red_ws2 = workspace.clone();
    let red_digest2 = dsr_digest.clone();
    let redact_dsr_task = tokio::spawn(async move {
        send_json(
            &red_app2,
            Method::POST,
            &format!("/api/checks/b75c-44-chk-dsr/revisions/{red_digest2}/redactions"),
            &red_cookie2,
            Some(json!({
                "workspaceId": red_ws2,
                "memberId": "operator",
                "requestId": "b75c-44-red-dsr",
                "redactedFields": ["repository", "observations.detail"],
                "reason": "Must block on checks FOR SHARE until DSR erasure finishes",
            })),
        )
        .await
    });

    assert!(
        wait_for_pg_blocker(&pool, pid_row, &redact_dsr_task).await,
        "create_check_redaction must lock checks FOR SHARE and wait behind FOR UPDATE"
    );

    // Tombstone via DSR erasure trigger inside tx_row and commit.
    let dsr_del = delete_record_to_tombstone(
        &mut tx_row,
        DeleteRecordParams {
            workspace_id: &workspace,
            evidence_class: EvidenceRetentionClass::ConnectorReceipts,
            record_id: "b75c-44-chk-dsr",
            actor_member_id: "operator",
            trigger: DeletionTrigger::DsrErasure,
            reason: "DSR erasure race",
            dsr_request_id: Some(dsr_id.parse::<i64>().unwrap()),
            verify_due: false,
            check_blockers: false,
        },
    )
    .await
    .unwrap();
    assert!(matches!(dsr_del, DeleteRecordOutcome::Deleted(_)));
    tx_row.commit().await.unwrap();

    let (st, red_dsr_resp) = redact_dsr_task.await.unwrap();
    assert_eq!(st, StatusCode::CONFLICT, "{red_dsr_resp}");
    assert_eq!(red_dsr_resp["error"], "evidence_tombstoned");

    // Neither live redactions NOR live unredacted review_evidence_receipts may exist for `b75c-44-chk-dsr`.
    let live_dsr_rows: (i64, i64) = sqlx::query_as(
        "SELECT
             (SELECT count(*) FROM evidence_redactions
              WHERE workspace_id = $1 AND check_id = 'b75c-44-chk-dsr' AND tombstoned_at IS NULL),
             (SELECT count(*) FROM review_evidence_receipts
              WHERE workspace_id = $1 AND check_id = 'b75c-44-chk-dsr' AND tombstoned_at IS NULL)",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(live_dsr_rows, (0, 0));

    // Also prove real POST /api/data-subject-requests/{id}/erasure/execute blocks behind L2(S, CR)
    // held by an active check redaction.
    insert_check_with_observation(
        &pool,
        &workspace,
        "b75c-44-chk-dsr2",
        "2025-01-01T12:00:00Z",
        "carol@contoso.example",
    )
    .await;
    let mut tx_l2s = pool.begin().await.unwrap();
    let pid_l2s: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *tx_l2s)
        .await
        .unwrap();
    sqlx::query("SELECT pg_advisory_xact_lock_shared(hashtextextended($1, 0))")
        .bind(format!(
            "evidence-retention-lifecycle:{workspace}:connector_receipts"
        ))
        .execute(&mut *tx_l2s)
        .await
        .unwrap();

    let dsr_app = app.clone();
    let dsr_cookie = operator.clone();
    let dsr_ws = workspace.clone();
    let dsr_id_clone = dsr_id.clone();
    let dsr_task = tokio::spawn(async move {
        send_json(
            &dsr_app,
            Method::POST,
            &format!("/api/data-subject-requests/{dsr_id_clone}/erasure/execute"),
            &dsr_cookie,
            Some(json!({
                "workspaceId": dsr_ws,
                "memberId": "operator",
                "requestId": "b75c-44-dsr-exec",
                "targets": [
                    { "evidenceClass": "connector_receipts", "recordId": "b75c-44-chk-dsr2" }
                ],
            })),
        )
        .await
    });

    assert!(
        wait_for_pg_blocker(&pool, pid_l2s, &dsr_task).await,
        "DSR erasure must wait on L2(X, CR) while check redaction holds L2(S, CR)"
    );
    tx_l2s.rollback().await.unwrap();
    let (st, dsr_exec_resp) = dsr_task.await.unwrap();
    assert_eq!(st, StatusCode::OK, "{dsr_exec_resp}");
    assert_eq!(
        dsr_exec_resp["tombstones"].as_array().unwrap().len(),
        1,
        "{dsr_exec_resp}"
    );
    let _ = store;
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn b75c_356_45a_lock_order_cycle_a_rules_engagement_and_retest_no_deadlock() {
    let _job_guard = JOB_RUN_ONCE_GUARD.read().await;
    let pool = test_pool().await;
    let (_dir, _store, app) = build_signed_app(pool.clone());
    let workspace = access::random_token().unwrap();
    let operator = sign_in_as(&pool, &app, &workspace, "operator", Role::Operator, &[]).await;

    // Insert check_z BEFORE check_a so heap-scan order is `check_z` -> `check_a` (reverse of
    // canonical `COLLATE "C" ASC` order `check_a` -> `check_z`).
    let check_z = "b75c-45a-check-z";
    let check_a = "b75c-45a-check-a";
    insert_check_with_observation(
        &pool,
        &workspace,
        check_z,
        "2026-01-10T10:00:00Z",
        "z-observation",
    )
    .await;
    insert_check_with_observation(
        &pool,
        &workspace,
        check_a,
        "2026-01-10T11:00:00Z",
        "a-observation",
    )
    .await;

    // --- Sub-case 1: rules::update_rule(CR) vs retest-order lock (`check_a` then `check_z`) ---
    let mut tx_retest_sim = pool.begin().await.unwrap();
    let pid_sim: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *tx_retest_sim)
        .await
        .unwrap();
    // Acquire `check_a` first (matching `retest::link` locking `ORDER BY id COLLATE "C" ASC`).
    sqlx::query("SELECT id FROM checks WHERE workspace_id = $1 AND id = $2 FOR UPDATE")
        .bind(&workspace)
        .bind(check_a)
        .fetch_one(&mut *tx_retest_sim)
        .await
        .unwrap();

    let rule_app = app.clone();
    let rule_cookie = operator.clone();
    let rule_ws = workspace.clone();
    let rule_task = tokio::spawn(async move {
        send_json(
            &rule_app,
            Method::PUT,
            "/api/retention/rules/connector_receipts",
            &rule_cookie,
            Some(json!({
                "workspaceId": rule_ws,
                "memberId": "operator",
                "retentionDays": 365,
            })),
        )
        .await
    });

    assert!(
        wait_for_pg_blocker(&pool, pid_sim, &rule_task).await,
        "rules::update_rule(CR) must block on check_a in COLLATE \"C\" ASC order"
    );

    // Request `check_z` FOR UPDATE while `rule_task` is blocked on `check_a`.
    // Without the ordered MATERIALIZED CTE in rules.rs, heap scan visits `check_z` first -> 40P01!
    let locked_z: String =
        sqlx::query_scalar("SELECT id FROM checks WHERE workspace_id = $1 AND id = $2 FOR UPDATE")
            .bind(&workspace)
            .bind(check_z)
            .fetch_one(&mut *tx_retest_sim)
            .await
            .expect(
                "canonical lock order must prevent 40P01 between retest and rules::update_rule",
            );
    assert_eq!(locked_z, check_z);
    tx_retest_sim.commit().await.unwrap();

    let (st, rule_resp) = rule_task.await.unwrap();
    assert_eq!(st, StatusCode::OK, "{rule_resp}");

    // --- Sub-case 2: audit_engagement::create (selection `check_z` + nonconformity `check_a`)
    //     vs retest-order lock (`check_a` then `check_z`) ---
    let digest_z = fetch_check_revision_digest(&app, &operator, check_z).await;
    let nc_id: i64 = sqlx::query_scalar(
        "INSERT INTO nonconformities
             (workspace_id, source_kind, check_id, discovered_on, created_by_member_id, request_id, request_digest)
         VALUES ($1, 'failed_check', $2, '2026-01-12', 'operator', 'b75c-45a-nc', $3)
         RETURNING id",
    )
    .bind(&workspace)
    .bind(check_a)
    .bind(vec![45u8; 32])
    .fetch_one(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO nonconformity_revisions
             (workspace_id, nonconformity_id, revision, title, description, severity,
              owner_member_id, due_on, status, revised_by_member_id, request_id, request_digest)
         VALUES ($1, $2, 1, 'NC Check A', 'Desc', 'high', 'operator', '2030-01-01', 'open',
                 'operator', 'b75c-45a-nc-rev', $3)",
    )
    .bind(&workspace)
    .bind(nc_id)
    .bind(vec![46u8; 32])
    .execute(&pool)
    .await
    .unwrap();

    let mut tx_retest_sim2 = pool.begin().await.unwrap();
    let pid_sim2: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *tx_retest_sim2)
        .await
        .unwrap();
    sqlx::query("SELECT id FROM checks WHERE workspace_id = $1 AND id = $2 FOR UPDATE")
        .bind(&workspace)
        .bind(check_a)
        .fetch_one(&mut *tx_retest_sim2)
        .await
        .unwrap();

    let today = Utc::now().date_naive();
    let access_end = (today + chrono::Duration::days(30))
        .format("%Y-%m-%d")
        .to_string();
    let access_start = today.format("%Y-%m-%d").to_string();

    let eng_app = app.clone();
    let eng_cookie = operator.clone();
    let eng_ws = workspace.clone();
    let eng_nc = nc_id.to_string();
    let eng_task = tokio::spawn(async move {
        send_json(
            &eng_app,
            Method::POST,
            "/api/audit-engagements",
            &eng_cookie,
            Some(json!({
                "workspaceId": eng_ws,
                "memberId": "operator",
                "requestId": "b75c-45a-eng",
                "title": "Ordered Lock Engagement",
                "periodFrom": "2026-01-01",
                "periodUntil": "2026-01-31",
                "accessStartsOn": access_start,
                "accessEndsOn": access_end,
                "selections": [
                    { "kind": "check", "checkId": check_z, "evidenceRevisionDigest": digest_z }
                ],
                "nonconformityIds": [eng_nc],
            })),
        )
        .await
    });

    assert!(
        wait_for_pg_blocker(&pool, pid_sim2, &eng_task).await,
        "audit_engagement::create must pre-lock check_a before check_z in one COLLATE \"C\" ASC pass"
    );

    // Without the single global pre-lock pass, `audit_engagement::create` locks `check_z` in
    // `selections` first and then blocks on `check_a` in `nonconformities` -> instant 40P01!
    let locked_z2: String = sqlx::query_scalar(
        "SELECT id FROM checks WHERE workspace_id = $1 AND id = $2 FOR UPDATE",
    )
    .bind(&workspace)
    .bind(check_z)
    .fetch_one(&mut *tx_retest_sim2)
    .await
    .expect("canonical lock order must prevent 40P01 between retest and audit_engagement::create");
    assert_eq!(locked_z2, check_z);
    tx_retest_sim2.commit().await.unwrap();

    let (st, eng_resp) = eng_task.await.unwrap();
    assert_eq!(st, StatusCode::CREATED, "{eng_resp}");
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn b75c_356_45c_platform_migration_three_way_fifo_no_deadlock() {
    const FIXTURE_ARCHIVE: &[u8] =
        include_bytes!("../../../web/tests/fixtures/ciso-assistant-backup-full.tar.gz");

    let _job_guard = JOB_RUN_ONCE_GUARD.read().await;
    let pool = test_pool().await;
    let (_dir, _store, app) = build_signed_app(pool.clone());
    let workspace = access::random_token().unwrap();
    let operator = sign_in_as(&pool, &app, &workspace, "operator", Role::Operator, &[]).await;

    // Tx U holds L3(X, UD) — the exact rule lock held by PUT /api/retention/rules/uploaded_documents.
    let mut tx_u = pool.begin().await.unwrap();
    let pid_u: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *tx_u)
        .await
        .unwrap();
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1, 0))")
        .bind(format!(
            "evidence-retention-rule:{workspace}:uploaded_documents"
        ))
        .execute(&mut *tx_u)
        .await
        .unwrap();

    // Spawn Tx M: POST /api/migrations with controls (writes access_events -> L3(S, AL)) AND
    // evidence documents (writes evidence_document_versions -> L3(S, UD)).
    let expected_digest = sha256_prefixed_bytes(FIXTURE_ARCHIVE);
    let mig_path = format!(
        "/api/migrations?workspaceId={workspace}&memberId=operator&requestId=b75c-45c-mig\
         &sourcePlatform=ciso_assistant\
         &fileName=ciso-assistant-backup-full.tar.gz\
         &periodFrom=2026-07-01&periodUntil=2026-10-01\
         &defaultClassification=confidential&defaultNextReviewOn=2027-03-01\
         &expectedArchiveDigest={expected_digest}"
    );
    let mig_app = app.clone();
    let mig_cookie = operator.clone();
    let mig_task = tokio::spawn(async move {
        let (st, _, bytes) = raw_request(
            &mig_app,
            Method::POST,
            &mig_path,
            &mig_cookie,
            Some("application/gzip"),
            FIXTURE_ARCHIVE.to_vec(),
        )
        .await;
        (
            st,
            serde_json::from_slice::<Value>(&bytes).unwrap_or(Value::Null),
        )
    });

    assert!(
        wait_for_pg_blocker(&pool, pid_u, &mig_task).await,
        "platform_migration must acquire L3(S, UD) and block on Tx U before inserting access_events"
    );
    let mig_pid: i32 = sqlx::query_scalar(
        "SELECT l.pid
         FROM pg_locks l
         JOIN pg_locks h
           ON h.locktype = l.locktype
          AND h.classid IS NOT DISTINCT FROM l.classid
          AND h.objid IS NOT DISTINCT FROM l.objid
         WHERE h.pid = $1 AND h.granted AND NOT l.granted AND l.locktype = 'advisory'
         LIMIT 1",
    )
    .bind(pid_u)
    .fetch_one(&pool)
    .await
    .expect("mig_task backend pid must be waiting on Tx U's L3(X, UD) advisory lock");

    // Spawn Tx A: PUT /api/retention/rules/activity_log (requests L3(X, AL)).
    // With `lock_rule_shared(UD)` in place, Tx M has NOT touched L3(S, AL) yet, so Tx A completes
    // `200 OK` immediately while Tx U still holds L3(X, UD). Without `lock_rule_shared(UD)`, Tx M
    // already holds L3(S, AL) from Loop 1, so Tx A blocks behind `mig_pid` in pg_locks!
    let al_app = app.clone();
    let al_cookie = operator.clone();
    let al_ws = workspace.clone();
    let al_task = tokio::spawn(async move {
        send_json(
            &al_app,
            Method::PUT,
            "/api/retention/rules/activity_log",
            &al_cookie,
            Some(json!({
                "workspaceId": al_ws,
                "memberId": "operator",
                "retentionDays": 365,
            })),
        )
        .await
    });

    // Wait deterministically (zero sleeps) until EITHER `al_task` finishes OR `al_task` blocks in
    // `pg_locks` behind `mig_pid` waiting on L3(X, AL).
    let mut al_blocked = false;
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    while std::time::Instant::now() < deadline && !al_task.is_finished() {
        al_blocked = sqlx::query_scalar(
            "SELECT EXISTS (
                 SELECT 1 FROM pg_locks l
                 JOIN pg_locks h
                   ON h.locktype = l.locktype
                  AND h.classid IS NOT DISTINCT FROM l.classid
                  AND h.objid IS NOT DISTINCT FROM l.objid
                 WHERE h.pid = $1 AND h.granted AND NOT l.granted AND l.locktype = 'advisory'
             )",
        )
        .bind(mig_pid)
        .fetch_one(&pool)
        .await
        .unwrap();
        if al_blocked {
            break;
        }
        tokio::task::yield_now().await;
    }

    if al_blocked {
        // Release Tx U cleanly before panicking so no stray transaction lingers in the shared DB.
        let _ = tx_u.rollback().await;
        let _ = al_task.await;
        let _ = mig_task.await;
        panic!("platform_migration must not hold L3(S, AL) while blocked on L3(X, UD)");
    }
    assert!(
        al_task.is_finished(),
        "PUT /api/retention/rules/activity_log must complete while Tx U still holds L3(X, UD)"
    );
    let (al_st, al_resp) = al_task.await.unwrap();
    assert_eq!(al_st, StatusCode::OK, "{al_resp}");

    // Complete Tx U by inserting an access_events row (acquiring L3(S, AL) via trigger, identical to
    // update_rule(UD)'s final record_lifecycle_event) and committing Tx U.
    sqlx::query(
        "INSERT INTO access_events (workspace_id, member_id, kind)
         VALUES ($1, 'operator', 'signed_in')",
    )
    .bind(&workspace)
    .execute(&mut *tx_u)
    .await
    .expect("Tx U access_events insert must not hit 3-way FIFO 40P01 deadlock");
    tx_u.commit().await.unwrap();

    let (mig_st, mig_resp) = mig_task.await.unwrap();
    assert_eq!(mig_st, StatusCode::CREATED, "{mig_resp}");
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn b75c_356_46_platform_migration_creates_live_version_when_tombstoned_and_locks_for_share() {
    let _job_guard = JOB_RUN_ONCE_GUARD.read().await;
    let pool = test_pool().await;
    let (_dir, store, app) = build_signed_app(pool.clone());
    let workspace = access::random_token().unwrap();
    let operator = sign_in_as(&pool, &app, &workspace, "operator", Role::Operator, &[]).await;

    // Build workspace-unique minimal CISO Assistant backup-full archives per migration run: each
    // run gets a distinct folder name (distinct `archive_digest`, avoiding archive-level replay
    // short-circuiting) while carrying the exact same control/evidence IDs and identical PDF bytes
    // (workspace-unique SHA-256 so `cleanup_unreferenced_blobs` genuinely unlinks the blob after v1
    // is tombstoned even when parallel tests run in the same PostgreSQL database).
    const CTRL_ID: &str = "40000000-0000-4000-8000-000000000001";
    const EV_ID: &str = "50000000-0000-4000-8000-000000000001";
    let unique_pdf = format!("%PDF-1.7\n% b75c-46 unique evidence for {workspace}\n").into_bytes();
    let pdf_sha256 = sha256_hex_bytes(&unique_pdf);
    let v1_path = format!("attachments/evidence-revisions/{EV_ID}_v1_q3-access-review.pdf");
    let run_migration = |app: Router, cookie: String, ws: String, req_id: &str, review_on: &str| {
        let objects = vec![
            json!({
                "model": "core.folder",
                "pk": "10000000-0000-4000-8000-000000000001",
                "fields": { "name": format!("B75C Migration Program {req_id}") }
            }),
            json!({
                "model": "iam.user",
                "pk": "20000000-0000-4000-8000-000000000001",
                "fields": { "email": "operator@northwind.example" }
            }),
            json!({
                "model": "core.appliedcontrol",
                "pk": CTRL_ID,
                "fields": {
                    "ref_id": "AC-01",
                    "name": "Quarterly production access review",
                    "description": "Review privileged production accounts every quarter.",
                    "status": "active",
                    "folder": "10000000-0000-4000-8000-000000000001",
                    "owner": ["20000000-0000-4000-8000-000000000001"],
                    "evidences": [EV_ID]
                }
            }),
            json!({
                "model": "core.evidence",
                "pk": EV_ID,
                "fields": {
                    "name": "Q3 production access review sign-off",
                    "ref_id": "EV-2026-Q3",
                    "owner": ["20000000-0000-4000-8000-000000000001"],
                    "applied_controls": [CTRL_ID],
                    "created_at": "2026-08-15T14:30:00Z"
                }
            }),
            json!({
                "model": "core.evidencerevision",
                "pk": "51000000-0000-4000-8000-000000000001",
                "fields": {
                    "evidence": EV_ID,
                    "version": 1,
                    "original_filename": "q3-access-review.pdf",
                    "attachment_hash": pdf_sha256,
                    "created_at": "2026-08-15T14:30:00Z"
                }
            }),
        ];
        let backup_gz = crate::platform_migration::test_support::gzip_bytes(
            &serde_json::to_vec(&objects).unwrap(),
        );
        let archive_bytes = crate::platform_migration::test_support::build_tar_gz(&[
            ("backup.json.gz", backup_gz.as_slice()),
            (v1_path.as_str(), unique_pdf.as_slice()),
        ]);
        let expected_digest = sha256_prefixed_bytes(&archive_bytes);
        let path = format!(
            "/api/migrations?workspaceId={ws}&memberId=operator&requestId={req_id}\
             &sourcePlatform=ciso_assistant\
             &fileName=ciso-assistant-backup-full.tar.gz\
             &periodFrom=2026-07-01&periodUntil=2026-10-01\
             &defaultClassification=confidential&defaultNextReviewOn={review_on}\
             &expectedArchiveDigest={expected_digest}"
        );
        async move {
            let (st, _, bytes) = raw_request(
                &app,
                Method::POST,
                &path,
                &cookie,
                Some("application/gzip"),
                archive_bytes,
            )
            .await;
            (
                st,
                serde_json::from_slice::<Value>(&bytes).unwrap_or(Value::Null),
            )
        }
    };

    // --- Sub-case A: Tombstone migrated v1, re-run migration -> must create live v2 + restore bytes ---
    let (st, mig1) = run_migration(
        app.clone(),
        operator.clone(),
        workspace.clone(),
        "b75c-46-mig-1",
        "2027-03-01",
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{mig1}");

    let (doc_id, ctrl_id, orig_digest): (i64, i64, String) = sqlx::query_as(
        "SELECT p.document_id, p.control_id, v.content_digest
         FROM control_document_pins p
         JOIN evidence_document_versions v
           ON (v.workspace_id, v.document_id, v.version)
            = (p.workspace_id, p.document_id, p.document_version)
         WHERE p.workspace_id = $1
         ORDER BY p.id ASC LIMIT 1",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();

    let (st, _, orig_bytes) = raw_request(
        &app,
        Method::GET,
        &format!("/api/documents/{doc_id}/versions/1/download"),
        &operator,
        None,
        Vec::new(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(!orig_bytes.is_empty());

    // Revise the control so v1 is no longer pinned to the current revision, then tombstone v1.
    revise_control(
        &app,
        &workspace,
        "operator",
        &operator,
        &ctrl_id.to_string(),
        1,
        "b75c-46-rev-ctrl",
        "Access Control Policy rev 2",
    )
    .await;
    let (st, rule_resp) = send_json(
        &app,
        Method::PUT,
        "/api/retention/rules/uploaded_documents",
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "retentionDays": 1,
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{rule_resp}");
    sqlx::query(
        "UPDATE evidence_document_versions
         SET uploaded_at = '2025-01-01T00:00:00Z', retention_due_at = '2025-01-02T00:00:00Z'
         WHERE workspace_id = $1 AND document_id = $2 AND version = 1",
    )
    .bind(&workspace)
    .bind(doc_id)
    .execute(&pool)
    .await
    .unwrap();
    let (st, run_resp) = send_json(
        &app,
        Method::POST,
        "/api/retention/run",
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "b75c-46-tombstone-v1",
            "evidenceClass": "uploaded_documents",
            "reason": "Tombstone v1 before re-migration",
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{run_resp}");
    assert_eq!(run_resp["deletedCount"], 1, "{run_resp}");
    assert!(
        store.read(&orig_digest).await.is_err(),
        "blob must be unlinked after v1 is tombstoned"
    );

    // Re-run migration with distinct option (defaultNextReviewOn=2027-03-02) so it re-executes
    // against the existing document whose v1 is now tombstoned.
    let (st, mig2) = run_migration(
        app.clone(),
        operator.clone(),
        workspace.clone(),
        "b75c-46-mig-2",
        "2027-03-02",
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{mig2}");

    let v2_tombstoned: Option<DateTime<Utc>> = sqlx::query_scalar(
        "SELECT tombstoned_at FROM evidence_document_versions
         WHERE workspace_id = $1 AND document_id = $2 AND version = 2",
    )
    .bind(&workspace)
    .bind(doc_id)
    .fetch_one(&pool)
    .await
    .expect("migration must create live v2 when v1 is tombstoned");
    assert!(v2_tombstoned.is_none());

    let pinned_v2: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM control_document_pins
         WHERE workspace_id = $1 AND control_id = $2 AND document_id = $3 AND document_version = 2",
    )
    .bind(&workspace)
    .bind(ctrl_id)
    .bind(doc_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(pinned_v2, 1, "new live v2 must be pinned to the control");

    let (st, _, v2_bytes) = raw_request(
        &app,
        Method::GET,
        &format!("/api/documents/{doc_id}/versions/2/download"),
        &operator,
        None,
        Vec::new(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(v2_bytes, orig_bytes);

    let (st, _, v1_err_bytes) = raw_request(
        &app,
        Method::GET,
        &format!("/api/documents/{doc_id}/versions/1/download"),
        &operator,
        None,
        Vec::new(),
    )
    .await;
    assert_eq!(st, StatusCode::CONFLICT);
    let v1_err: Value = serde_json::from_slice(&v1_err_bytes).unwrap();
    assert_eq!(v1_err["error"], "evidence_tombstoned");

    // --- Sub-case B: pg_locks race — retention holds L2(X, UD), tombstones v2 while mig3 waits ---
    revise_control(
        &app,
        &workspace,
        "operator",
        &operator,
        &ctrl_id.to_string(),
        2,
        "b75c-46-rev-ctrl-3",
        "Access Control Policy rev 3",
    )
    .await;
    sqlx::query(
        "UPDATE evidence_document_versions
         SET uploaded_at = '2025-01-01T00:00:00Z', retention_due_at = '2025-01-02T00:00:00Z'
         WHERE workspace_id = $1 AND document_id = $2 AND version = 2",
    )
    .bind(&workspace)
    .bind(doc_id)
    .execute(&pool)
    .await
    .unwrap();

    let mut tx_ret = pool.begin().await.unwrap();
    let pid_ret: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *tx_ret)
        .await
        .unwrap();
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1, 0))")
        .bind(format!(
            "evidence-retention-lifecycle:{workspace}:uploaded_documents"
        ))
        .execute(&mut *tx_ret)
        .await
        .unwrap();

    let mig3_task = tokio::spawn(run_migration(
        app.clone(),
        operator.clone(),
        workspace.clone(),
        "b75c-46-mig-3",
        "2027-03-03",
    ));

    assert!(
        wait_for_pg_blocker(&pool, pid_ret, &mig3_task).await,
        "platform_migration must acquire L2(S, UD) and wait behind concurrent retention L2(X, UD)"
    );

    let del_v2 = delete_record_to_tombstone(
        &mut tx_ret,
        DeleteRecordParams {
            workspace_id: &workspace,
            evidence_class: EvidenceRetentionClass::UploadedDocuments,
            record_id: &format!("{doc_id}:v2"),
            actor_member_id: "operator",
            trigger: DeletionTrigger::Manual,
            reason: "Concurrent tombstone during migration race",
            dsr_request_id: None,
            verify_due: true,
            check_blockers: true,
        },
    )
    .await
    .unwrap();
    assert!(matches!(del_v2, DeleteRecordOutcome::Deleted(_)));
    tx_ret.commit().await.unwrap();

    let (st, mig3) = mig3_task.await.unwrap();
    assert_eq!(st, StatusCode::CREATED, "{mig3}");

    // Migration saw v2 tombstoned after L2(S, UD) unblocked and created live v3 with bytes!
    let (st, _, v3_bytes) = raw_request(
        &app,
        Method::GET,
        &format!("/api/documents/{doc_id}/versions/3/download"),
        &operator,
        None,
        Vec::new(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(v3_bytes, orig_bytes);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn b75c_356_55_tombstone_race_returns_409_in_text_redaction_and_github_window_sample() {
    use std::num::NonZeroU64;

    let _job_guard = JOB_RUN_ONCE_GUARD.read().await;
    let pool = test_pool().await;
    let (_dir, store, app) = build_signed_app(pool.clone());
    let workspace = access::random_token().unwrap();
    let operator = sign_in_as(&pool, &app, &workspace, "operator", Role::Operator, &[]).await;

    // --- Sub-case A: github_window_sample with a tombstoned check whose capture row was deleted ---
    let mut tx = pool.begin().await.unwrap();
    let captured = crate::github_store::store_capture(
        &mut tx,
        Some(&store),
        &workspace,
        &crate::github_transport::Repository {
            owner: "acme",
            name: "window-repo",
        },
        NonZeroU64::new(55).unwrap(),
        deterministic_github_capture(),
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();
    let check_id = captured.check_id;
    let check_digest = fetch_check_revision_digest(&app, &operator, &check_id).await;

    sqlx::query(
        "INSERT INTO github_collection_checkpoints (workspace_id, installation_id, repository_id)
         VALUES ($1, 7, 901) ON CONFLICT DO NOTHING",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();
    let run_id: String = sqlx::query_scalar(
        "INSERT INTO github_collection_runs
             (workspace_id, installation_id, repository_id, window_from, window_until, captured, check_ids, failure)
         VALUES ($1, 7, 901, '2025-11-24T00:00:00Z', '2025-11-26T00:00:00Z', 1, $2, NULL)
         RETURNING id::text",
    )
    .bind(&workspace)
    .bind(vec![check_id.clone()])
    .fetch_one(&pool)
    .await
    .unwrap();

    // Tombstone the check via retention (which hard-deletes `github_change_captures`).
    let (st, rule_resp) = send_json(
        &app,
        Method::PUT,
        "/api/retention/rules/connector_receipts",
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "retentionDays": 1,
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{rule_resp}");
    sqlx::query(
        "UPDATE checks
         SET checked_at = '2025-01-01T00:00:00Z', retention_due_at = '2025-01-02T00:00:00Z'
         WHERE workspace_id = $1 AND id = $2",
    )
    .bind(&workspace)
    .bind(&check_id)
    .execute(&pool)
    .await
    .unwrap();
    let (st, run_resp) = send_json(
        &app,
        Method::POST,
        "/api/retention/run",
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "b75c-55-tomb-gh",
            "evidenceClass": "connector_receipts",
            "reason": "Tombstone GitHub capture",
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{run_resp}");
    assert_eq!(run_resp["deletedCount"], 1, "{run_resp}");

    // Pinning this window sample in a new engagement must return 409 evidence_tombstoned (NOT 400).
    let today = Utc::now().date_naive();
    let (st, eng_resp) = send_json(
        &app,
        Method::POST,
        "/api/audit-engagements",
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "b75c-55-eng-gh",
            "title": "Tombstoned Window Engagement",
            "periodFrom": "2025-11-01",
            "periodUntil": "2025-12-01",
            "accessStartsOn": today.format("%Y-%m-%d").to_string(),
            "accessEndsOn": (today + chrono::Duration::days(30)).format("%Y-%m-%d").to_string(),
            "selections": [],
            "githubWindowSample": {
                "collectionRunId": run_id,
                "samples": [
                    { "checkId": check_id, "evidenceRevisionDigest": check_digest }
                ],
            },
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CONFLICT, "{eng_resp}");
    assert_eq!(eng_resp["error"], "evidence_tombstoned", "{eng_resp}");

    // --- Sub-case B: text redaction on tombstoned doc with unlinked blob -> 409 evidence_tombstoned,
    //     while a live doc with missing blob still reports 500 document_unavailable ---
    let tomb_bytes = format!("Contact alice@example.com ({workspace}) for details\n").into_bytes();
    let live_bytes = format!("Contact bob@example.com ({workspace}) for details\n").into_bytes();
    let txt_tomb = upload_document(
        &app,
        &workspace,
        "operator",
        &operator,
        "b75c-55-doc-tomb",
        "TombstonedNote",
        "note-tomb.txt",
        "text/plain",
        &tomb_bytes,
    )
    .await;
    let txt_live = upload_document(
        &app,
        &workspace,
        "operator",
        &operator,
        "b75c-55-doc-live",
        "MissingBlobNote",
        "note-live.txt",
        "text/plain",
        &live_bytes,
    )
    .await;

    // Tombstone `txt_tomb` via retention (unlinks its blob).
    let (st, _) = send_json(
        &app,
        Method::PUT,
        "/api/retention/rules/uploaded_documents",
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "retentionDays": 1,
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    sqlx::query(
        "UPDATE evidence_document_versions
         SET uploaded_at = '2025-01-01T00:00:00Z', retention_due_at = '2025-01-02T00:00:00Z'
         WHERE workspace_id = $1 AND document_id = $2",
    )
    .bind(&workspace)
    .bind(txt_tomb.parse::<i64>().unwrap())
    .execute(&pool)
    .await
    .unwrap();
    let (st, run_doc) = send_json(
        &app,
        Method::POST,
        "/api/retention/run",
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "b75c-55-tomb-doc",
            "evidenceClass": "uploaded_documents",
            "reason": "Tombstone text doc",
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{run_doc}");
    assert_eq!(run_doc["deletedCount"], 1, "{run_doc}");

    let (st, tomb_red_resp) = send_json(
        &app,
        Method::POST,
        &format!("/api/documents/{txt_tomb}/versions/1/redactions/text"),
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "b75c-55-red-tomb",
            "redactTerms": ["alice@example.com"],
            "redactedFields": ["email"],
            "reason": "Tombstoned doc must return 409",
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CONFLICT, "{tomb_red_resp}");
    assert_eq!(
        tomb_red_resp["error"], "evidence_tombstoned",
        "{tomb_red_resp}"
    );

    // Directly exercise the off-tx `read_stored_or_tombstoned` helper (bypassing Phase 1's early
    // check) to prove a missing blob maps to `409 evidence_tombstoned` when the DB row was
    // concurrently tombstoned and stays `500 document_unavailable` when the DB row is still live.
    let tomb_doc_id = txt_tomb.parse::<i64>().unwrap();
    let tomb_digest: String = sqlx::query_scalar(
        "SELECT content_digest FROM evidence_document_versions
         WHERE workspace_id = $1 AND document_id = $2 AND version = 1",
    )
    .bind(&workspace)
    .bind(tomb_doc_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(
        store.read(&tomb_digest).await.is_err(),
        "tombstoned text doc blob must be unlinked from disk"
    );
    async fn app_error_response(error: crate::AppError) -> (StatusCode, Value) {
        let resp = axum::response::IntoResponse::into_response(error);
        let status = resp.status();
        let bytes = to_bytes(resp.into_body(), usize::MAX).await.unwrap();
        let body: Value = serde_json::from_slice(&bytes).unwrap();
        (status, body)
    }

    let tomb_helper_err = crate::evidence_documents::read_stored_or_tombstoned(
        &pool,
        &store,
        crate::evidence_documents::StoredBlobRow::DocumentVersion {
            workspace_id: &workspace,
            document_id: tomb_doc_id,
            version: 1,
        },
        &tomb_digest,
        crate::ErrorCode::DocumentUnavailable,
    )
    .await
    .expect_err("read_stored_or_tombstoned must return 409 on tombstoned missing blob");
    let (tomb_helper_status, tomb_helper_body) = app_error_response(tomb_helper_err).await;
    assert_eq!(tomb_helper_status, StatusCode::CONFLICT);
    assert_eq!(
        tomb_helper_body["error"], "evidence_tombstoned",
        "{tomb_helper_body}"
    );

    // Delete `txt_live`'s blob directly from disk while keeping `tombstoned_at IS NULL` -> 500.
    let live_doc_id = txt_live.parse::<i64>().unwrap();
    let live_digest: String = sqlx::query_scalar(
        "SELECT content_digest FROM evidence_document_versions
         WHERE workspace_id = $1 AND document_id = $2 AND version = 1",
    )
    .bind(&workspace)
    .bind(live_doc_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    store.remove(&live_digest).await.unwrap();

    let live_helper_err = crate::evidence_documents::read_stored_or_tombstoned(
        &pool,
        &store,
        crate::evidence_documents::StoredBlobRow::DocumentVersion {
            workspace_id: &workspace,
            document_id: live_doc_id,
            version: 1,
        },
        &live_digest,
        crate::ErrorCode::DocumentUnavailable,
    )
    .await
    .expect_err("read_stored_or_tombstoned must keep 500 on live missing blob");
    let (live_helper_status, live_helper_body) = app_error_response(live_helper_err).await;
    assert_eq!(live_helper_status, StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(
        live_helper_body["error"], "document_unavailable",
        "{live_helper_body}"
    );

    let (st, live_missing_resp) = send_json(
        &app,
        Method::POST,
        &format!("/api/documents/{txt_live}/versions/1/redactions/text"),
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "b75c-55-red-live-missing",
            "redactTerms": ["bob@example.com"],
            "redactedFields": ["email"],
            "reason": "Non-tombstoned missing blob must still report 500",
        })),
    )
    .await;
    assert_eq!(st, StatusCode::INTERNAL_SERVER_ERROR, "{live_missing_resp}");
    assert_eq!(
        live_missing_resp["error"], "document_unavailable",
        "{live_missing_resp}"
    );

    // --- Sub-case C (356-63): single-tx Read-Committed race across all three StoredBlobRow
    //     variants, live-missing 500 vs tombstoned 409 on all four GET download routes, and
    //     real SQLSTATE 25P02 DB-lookup error preserving 500 with caller's exact ErrorCode ---
    let ctrl_id = create_control(
        &app,
        &workspace,
        "operator",
        &operator,
        "b75d-63-ctrl",
        "CC6.1",
    )
    .await;
    let dl_live_orig = format!("%PDF-1.7 b75d-63 live original {workspace}").into_bytes();
    let dl_live_red = format!("%PDF-1.7 b75d-63 live redacted {workspace}").into_bytes();
    let dl_tomb_orig = format!("%PDF-1.7 b75d-63 tomb original {workspace}").into_bytes();
    let dl_tomb_red = format!("%PDF-1.7 b75d-63 tomb redacted {workspace}").into_bytes();

    let doc_live = upload_document(
        &app,
        &workspace,
        "operator",
        &operator,
        "b75d-63-doc-live",
        "DownloadLiveDoc",
        "dl-live.pdf",
        "application/pdf",
        &dl_live_orig,
    )
    .await;
    let doc_tomb = upload_document(
        &app,
        &workspace,
        "operator",
        &operator,
        "b75d-63-doc-tomb",
        "DownloadTombDoc",
        "dl-tomb.pdf",
        "application/pdf",
        &dl_tomb_orig,
    )
    .await;

    let upload_file_redaction = |doc: &str, req_id: &str, file_name: &str, bytes: &[u8]| {
        let app = app.clone();
        let workspace = workspace.clone();
        let operator = operator.clone();
        let uri = format!(
            "/api/documents/{doc}/versions/1/redactions?workspaceId={workspace}&memberId=operator\
             &requestId={req_id}&fileName={file_name}&sha256={}\
             &redactedFields=email&reason=Synthetic%20redaction",
            sha256_prefixed_bytes(bytes)
        );
        let payload = bytes.to_vec();
        async move {
            let (st, _, body) = raw_request(
                &app,
                Method::POST,
                &uri,
                &operator,
                Some("application/pdf"),
                payload,
            )
            .await;
            let parsed: Value = serde_json::from_slice(&body).unwrap();
            assert_eq!(st, StatusCode::CREATED, "{parsed}");
            parsed["redaction"]["id"].as_str().unwrap().to_owned()
        }
    };
    let red_live_id = upload_file_redaction(
        &doc_live,
        "b75d-63-red-live",
        "dl-live-redacted.pdf",
        &dl_live_red,
    )
    .await;
    let red_tomb_id = upload_file_redaction(
        &doc_tomb,
        "b75d-63-red-tomb",
        "dl-tomb-redacted.pdf",
        &dl_tomb_red,
    )
    .await;

    let pin_live = pin_document(
        &app,
        &workspace,
        "operator",
        &operator,
        &ctrl_id,
        &doc_live,
        1,
        "b75d-63-pin-live",
    )
    .await;
    let pin_tomb = pin_document(
        &app,
        &workspace,
        "operator",
        &operator,
        &ctrl_id,
        &doc_tomb,
        1,
        "b75d-63-pin-tomb",
    )
    .await;

    let (st, eng_unres) = send_json(
        &app,
        Method::POST,
        "/api/audit-engagements",
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "b75d-63-eng-unrestricted",
            "title": "Unrestricted Download Engagement",
            "periodFrom": "2026-01-01",
            "periodUntil": "2026-01-31",
            "accessStartsOn": "2026-01-01",
            "accessEndsOn": "2999-12-31",
            "selections": [],
            "documentVersionSelections": [
                { "controlId": ctrl_id, "pinId": pin_live },
                { "controlId": ctrl_id, "pinId": pin_tomb },
            ],
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{eng_unres}");
    let eng_unres_id = eng_unres["id"].as_str().unwrap().to_owned();
    release_engagement(&app, &workspace, "operator", &operator, &eng_unres_id).await;
    complete_engagement(&app, &workspace, "operator", &operator, &eng_unres_id).await;

    let (st, eng_res) = send_json(
        &app,
        Method::POST,
        "/api/audit-engagements",
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "b75d-63-eng-restricted",
            "title": "Restricted Download Engagement",
            "periodFrom": "2026-01-01",
            "periodUntil": "2026-01-31",
            "accessStartsOn": "2026-01-01",
            "accessEndsOn": "2999-12-31",
            "restrictedExportClasses": ["document_versions"],
            "selections": [],
            "documentVersionSelections": [
                { "controlId": ctrl_id, "pinId": pin_live },
                { "controlId": ctrl_id, "pinId": pin_tomb },
            ],
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{eng_res}");
    let eng_res_id = eng_res["id"].as_str().unwrap().to_owned();
    release_engagement(&app, &workspace, "operator", &operator, &eng_res_id).await;
    complete_engagement(&app, &workspace, "operator", &operator, &eng_res_id).await;

    revise_control(
        &app,
        &workspace,
        "operator",
        &operator,
        &ctrl_id,
        1,
        "b75d-63-ctrl-rev2",
        "CC6.1 rev 2",
    )
    .await;

    let (st, prowler_settings) = send_json(
        &app,
        Method::PUT,
        "/api/prowler-imports/settings",
        &operator,
        Some(json!({
            "awsAccountId": "123456789012",
            "expectedChecks": [],
            "expectedRegions": [],
            "expectedServices": [],
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{prowler_settings}");

    let mk_prowler_payload = |uid: &str, check_code: &str, observed_unix: i64| {
        serde_json::to_vec(&[json!({
            "class_uid": 2004,
            "type_uid": 200401,
            "category_uid": 2,
            "activity_id": 1,
            "status": "New",
            "status_id": 1,
            "status_code": "PASS",
            "time": observed_unix,
            "cloud": {
                "provider": "aws",
                "region": "us-east-1",
                "account": { "uid": "123456789012" },
            },
            "metadata": {
                "version": "1.5.0",
                "profiles": ["cloud", "datetime"],
                "event_code": check_code,
                "product": { "uid": "prowler", "version": "5.54.0" },
            },
            "finding_info": { "uid": uid, "title": format!("Prowler {check_code}") },
            "resources": [{
                "uid": format!("arn:aws:s3:us-east-1:123456789012:bucket/{uid}"),
                "region": "us-east-1",
                "type": "AwsS3Bucket",
                "group": { "name": "s3" },
            }],
        })])
        .unwrap()
    };
    let prowler_live_bytes = mk_prowler_payload(
        &format!("b75d-63-live-{workspace}"),
        "s3_account_level_public_access_blocks",
        Utc::now().timestamp(),
    );
    let prowler_tomb_bytes = mk_prowler_payload(
        &format!("b75d-63-tomb-{workspace}"),
        "s3_bucket_public_access",
        DateTime::parse_from_rfc3339("2025-01-01T00:00:00Z")
            .unwrap()
            .timestamp(),
    );
    let prowler_live_sha = sha256_hex_bytes(&prowler_live_bytes);
    let prowler_tomb_sha = sha256_hex_bytes(&prowler_tomb_bytes);

    let (st, _, imp_live_body) = raw_request(
        &app,
        Method::POST,
        "/api/prowler-imports?fileName=b75d-63-live.ocsf.json",
        &operator,
        Some("application/json"),
        prowler_live_bytes,
    )
    .await;
    let imp_live: Value = serde_json::from_slice(&imp_live_body).unwrap();
    assert_eq!(st, StatusCode::CREATED, "{imp_live}");
    let scan_live = imp_live["import"]["id"].as_str().unwrap().to_owned();

    let (st, _, imp_tomb_body) = raw_request(
        &app,
        Method::POST,
        "/api/prowler-imports?fileName=b75d-63-tomb.ocsf.json",
        &operator,
        Some("application/json"),
        prowler_tomb_bytes,
    )
    .await;
    let imp_tomb: Value = serde_json::from_slice(&imp_tomb_body).unwrap();
    assert_eq!(st, StatusCode::CREATED, "{imp_tomb}");
    let scan_tomb = imp_tomb["import"]["id"].as_str().unwrap().to_owned();

    let scan_live_id: i64 = scan_live.parse().unwrap();
    let scan_tomb_id: i64 = scan_tomb.parse().unwrap();
    sqlx::query(
        "UPDATE checks c
         SET retention_due_at = '2099-01-01T00:00:00Z'
         FROM prowler_scan_findings f
         WHERE f.workspace_id = $1
           AND f.scan_id = $2
           AND (c.workspace_id, c.id) = (f.workspace_id, f.check_id)",
    )
    .bind(&workspace)
    .bind(scan_live_id)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "UPDATE checks c
         SET retention_due_at = '2025-01-02T00:00:00Z'
         FROM prowler_scan_findings f
         WHERE f.workspace_id = $1
           AND f.scan_id = $2
           AND (c.workspace_id, c.id) = (f.workspace_id, f.check_id)",
    )
    .bind(&workspace)
    .bind(scan_tomb_id)
    .execute(&pool)
    .await
    .unwrap();

    // Unlink live blobs directly on disk while DB rows stay live (`tombstoned_at IS NULL`).
    let dl_live_orig_digest = sha256_hex_bytes(&dl_live_orig);
    let dl_live_red_digest = sha256_hex_bytes(&dl_live_red);
    store.remove(&dl_live_orig_digest).await.unwrap();
    store.remove(&dl_live_red_digest).await.unwrap();
    store.remove(&prowler_live_sha).await.unwrap();

    for (uri, expected_code) in [
        (
            format!("/api/documents/{doc_live}/versions/1/download"),
            "document_unavailable",
        ),
        (
            format!("/api/documents/{doc_live}/versions/1/redactions/{red_live_id}/download"),
            "document_unavailable",
        ),
        (
            format!(
                "/api/audit-engagements/{eng_unres_id}/documents/{doc_live}/versions/1/download"
            ),
            "document_unavailable",
        ),
        (
            format!(
                "/api/audit-engagements/{eng_unres_id}/documents/{doc_live}/versions/1/download?variant=redacted"
            ),
            "document_unavailable",
        ),
        (
            format!("/api/audit-engagements/{eng_res_id}/documents/{doc_live}/versions/1/download"),
            "document_unavailable",
        ),
        (
            format!("/api/prowler-imports/{scan_live}/source"),
            "prowler_source_unavailable",
        ),
    ] {
        let (st, err_body) = send_json(&app, Method::GET, &uri, &operator, None).await;
        assert_eq!(st, StatusCode::INTERNAL_SERVER_ERROR, "{uri}: {err_body}");
        assert_eq!(err_body["error"], expected_code, "{uri}: {err_body}");
    }

    // Backdate `doc_tomb` so retention tombstones both `doc_tomb` v1 and `red_tomb_id`.
    let doc_tomb_id: i64 = doc_tomb.parse().unwrap();
    let red_tomb_id_num: i64 = red_tomb_id.parse().unwrap();
    let dl_tomb_orig_digest = sha256_hex_bytes(&dl_tomb_orig);
    let dl_tomb_red_digest = sha256_hex_bytes(&dl_tomb_red);
    sqlx::query(
        "UPDATE evidence_document_versions
         SET uploaded_at = '2025-01-01T00:00:00Z', retention_due_at = '2025-01-02T00:00:00Z'
         WHERE workspace_id = $1 AND document_id = $2",
    )
    .bind(&workspace)
    .bind(doc_tomb_id)
    .execute(&pool)
    .await
    .unwrap();

    // Open a single Read-Committed transaction matching the four GET download handlers:
    // unlocked pre-tombstone SELECTs see `tombstoned_at IS NULL`, then concurrent retention runs
    // commit tombstoning + blob unlinking on separate connections while `tx_race` stays open.
    let mut tx_race = pool.begin().await.unwrap();
    let doc_live_before: bool = sqlx::query_scalar(
        "SELECT tombstoned_at IS NULL FROM evidence_document_versions
         WHERE workspace_id = $1 AND document_id = $2 AND version = 1",
    )
    .bind(&workspace)
    .bind(doc_tomb_id)
    .fetch_one(&mut *tx_race)
    .await
    .unwrap();
    let red_live_before: bool = sqlx::query_scalar(
        "SELECT tombstoned_at IS NULL FROM evidence_redactions
         WHERE workspace_id = $1 AND id = $2",
    )
    .bind(&workspace)
    .bind(red_tomb_id_num)
    .fetch_one(&mut *tx_race)
    .await
    .unwrap();
    let scan_live_before: bool = sqlx::query_scalar(
        "SELECT tombstoned_at IS NULL FROM prowler_scan_imports
         WHERE workspace_id = $1 AND id = $2",
    )
    .bind(&workspace)
    .bind(scan_tomb_id)
    .fetch_one(&mut *tx_race)
    .await
    .unwrap();
    assert!(doc_live_before && red_live_before && scan_live_before);

    let (st, tomb_doc_run) = send_json(
        &app,
        Method::POST,
        "/api/retention/run",
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "b75d-63-tomb-doc-run",
            "evidenceClass": "uploaded_documents",
            "reason": "Concurrent tombstone race on document and redaction",
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{tomb_doc_run}");
    assert_eq!(tomb_doc_run["deletedCount"], 1, "{tomb_doc_run}");

    let (st, tomb_prowler_run) = send_json(
        &app,
        Method::POST,
        "/api/retention/run",
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "b75d-63-tomb-prowler-run",
            "evidenceClass": "connector_receipts",
            "reason": "Concurrent tombstone race on Prowler scan import",
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{tomb_prowler_run}");
    assert_eq!(tomb_prowler_run["deletedCount"], 1, "{tomb_prowler_run}");

    assert!(store.read(&dl_tomb_orig_digest).await.is_err());
    assert!(store.read(&dl_tomb_red_digest).await.is_err());
    assert!(store.read(&prowler_tomb_sha).await.is_err());

    // Calling `read_stored_or_tombstoned(&mut *tx_race, ...)` on that same open transaction sees
    // the fresh Read-Committed statement snapshot and returns `409 evidence_tombstoned` for all
    // three `StoredBlobRow` variants.
    for (row, digest, code) in [
        (
            crate::evidence_documents::StoredBlobRow::DocumentVersion {
                workspace_id: &workspace,
                document_id: doc_tomb_id,
                version: 1,
            },
            dl_tomb_orig_digest.as_str(),
            crate::ErrorCode::DocumentUnavailable,
        ),
        (
            crate::evidence_documents::StoredBlobRow::DocumentRedaction {
                workspace_id: &workspace,
                redaction_id: red_tomb_id_num,
            },
            dl_tomb_red_digest.as_str(),
            crate::ErrorCode::DocumentUnavailable,
        ),
        (
            crate::evidence_documents::StoredBlobRow::ProwlerScanImport {
                workspace_id: &workspace,
                scan_id: scan_tomb_id,
            },
            prowler_tomb_sha.as_str(),
            crate::ErrorCode::ProwlerSourceUnavailable,
        ),
    ] {
        let err = crate::evidence_documents::read_stored_or_tombstoned(
            &mut *tx_race,
            &store,
            row,
            digest,
            code,
        )
        .await
        .expect_err("concurrent tombstone inside same Read-Committed tx must return 409");
        let (st, body) = app_error_response(err).await;
        assert_eq!(st, StatusCode::CONFLICT, "{row:?}: {body}");
        assert_eq!(body["error"], "evidence_tombstoned", "{row:?}: {body}");
    }
    drop(tx_race);

    // All four GET download routes (original, redaction, unrestricted original & ?variant=redacted,
    // restricted redacted, and Prowler source) return `409 evidence_tombstoned` once tombstoned.
    for uri in [
        format!("/api/documents/{doc_tomb}/versions/1/download"),
        format!("/api/documents/{doc_tomb}/versions/1/redactions/{red_tomb_id}/download"),
        format!("/api/audit-engagements/{eng_unres_id}/documents/{doc_tomb}/versions/1/download"),
        format!(
            "/api/audit-engagements/{eng_unres_id}/documents/{doc_tomb}/versions/1/download?variant=redacted"
        ),
        format!("/api/audit-engagements/{eng_res_id}/documents/{doc_tomb}/versions/1/download"),
        format!("/api/prowler-imports/{scan_tomb}/source"),
    ] {
        let (st, body) = send_json(&app, Method::GET, &uri, &operator, None).await;
        assert_eq!(st, StatusCode::CONFLICT, "{uri}: {body}");
        assert_eq!(body["error"], "evidence_tombstoned", "{uri}: {body}");
    }

    // Real DB lookup error (`SQLSTATE 25P02`) on an already-tombstoned row whose blob is unlinked
    // must preserve `500` with the caller's exact `ErrorCode` rather than reporting `409`.
    let mut aborted_tx = pool.begin().await.unwrap();
    let aborted = sqlx::query("SELECT 1 / 0").execute(&mut *aborted_tx).await;
    assert!(aborted.is_err());
    for (row, digest, code, expected_code) in [
        (
            crate::evidence_documents::StoredBlobRow::DocumentVersion {
                workspace_id: &workspace,
                document_id: doc_tomb_id,
                version: 1,
            },
            dl_tomb_orig_digest.as_str(),
            crate::ErrorCode::DocumentUnavailable,
            "document_unavailable",
        ),
        (
            crate::evidence_documents::StoredBlobRow::DocumentRedaction {
                workspace_id: &workspace,
                redaction_id: red_tomb_id_num,
            },
            dl_tomb_red_digest.as_str(),
            crate::ErrorCode::DocumentUnavailable,
            "document_unavailable",
        ),
        (
            crate::evidence_documents::StoredBlobRow::ProwlerScanImport {
                workspace_id: &workspace,
                scan_id: scan_tomb_id,
            },
            prowler_tomb_sha.as_str(),
            crate::ErrorCode::ProwlerSourceUnavailable,
            "prowler_source_unavailable",
        ),
    ] {
        let err = crate::evidence_documents::read_stored_or_tombstoned(
            &mut *aborted_tx,
            &store,
            row,
            digest,
            code,
        )
        .await
        .expect_err("DB lookup error on tombstoned missing blob must preserve 500");
        let (st, body) = app_error_response(err).await;
        assert_eq!(st, StatusCode::INTERNAL_SERVER_ERROR, "{row:?}: {body}");
        assert_eq!(body["error"], expected_code, "{row:?}: {body}");
    }
    drop(aborted_tx);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn b75c_356_56_compact_0162_record_ids_handle_max_ado_email_and_canonicality() {
    let _job_guard = JOB_RUN_ONCE_GUARD.read().await;
    let pool = test_pool().await;
    let (_dir, _store, app) = build_signed_app(pool.clone());
    let workspace = access::random_token().unwrap();
    let operator = sign_in_as(&pool, &app, &workspace, "operator", Role::Operator, &[]).await;

    // Construct two distinct 254-char emails at the exact `EMAIL_MAX` limit accepted by Azure
    // DevOps (`valid_email`) sharing their first 249 characters.
    let long_email_1 = format!(
        "{}@{}.{}.{}.ex01.com",
        "a".repeat(64),
        "b".repeat(60),
        "c".repeat(60),
        "d".repeat(58),
    );
    let long_email_2 = format!(
        "{}@{}.{}.{}.ex02.com",
        "a".repeat(64),
        "b".repeat(60),
        "c".repeat(60),
        "d".repeat(58),
    );
    assert_eq!(long_email_1.len(), open_compliance_core::limits::EMAIL_MAX);
    assert_eq!(long_email_2.len(), open_compliance_core::limits::EMAIL_MAX);

    // Ingest through the real Azure DevOps connector store helper (`valid_email` path).
    let mut tx = pool.begin().await.unwrap();
    open_compliance_azure_devops::azure_devops::store::record_known_identities_for_test(
        &mut tx,
        &workspace,
        &[
            (
                None,
                Some(long_email_1.as_str()),
                Some(long_email_1.as_str()),
            ),
            (
                None,
                Some(long_email_2.as_str()),
                Some(long_email_2.as_str()),
            ),
            (None, Some("alice@contoso.com"), Some("alice@contoso.com")),
        ],
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();

    let ado_ingested: i64 =
        sqlx::query_scalar("SELECT count(*) FROM azure_devops_identities WHERE workspace_id = $1")
            .bind(&workspace)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(
        ado_ingested, 3,
        "connector must accept both 254-char EMAIL_MAX identities plus short email"
    );

    // Also test a literal `sha256:`-prefixed identity key (collision-free escaping) and a
    // 250-char GitLab username exceeding MAX_RECORD_ID_LEN when prefixed.
    let literal_sha_key = "sha256:literal-key";
    let long_gl_user = "g".repeat(250);
    let old_ts = "2025-01-01T00:00:00Z";
    sqlx::query(
        "INSERT INTO azure_devops_identities
             (workspace_id, identity_key, last_seen_at)
         VALUES ($1, $2, $3::timestamptz)",
    )
    .bind(&workspace)
    .bind(literal_sha_key)
    .bind(old_ts)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO gitlab_project_identities
             (workspace_id, project_id, username_lower, gitlab_user_id, username, last_seen_at)
         VALUES ($1, 77, $2, 9001, $2, $3::timestamptz)",
    )
    .bind(&workspace)
    .bind(&long_gl_user)
    .bind(old_ts)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "UPDATE azure_devops_identities
         SET last_seen_at = $2::timestamptz
         WHERE workspace_id = $1",
    )
    .bind(&workspace)
    .bind(old_ts)
    .execute(&pool)
    .await
    .unwrap();

    let (st, rule) = send_json(
        &app,
        Method::PUT,
        "/api/retention/rules/people_records",
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "retentionDays": 1,
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{rule}");

    let id_1 = format_azure_devops_identity_record_id(&long_email_1);
    let id_2 = format_azure_devops_identity_record_id(&long_email_2);
    let id_short = format_azure_devops_identity_record_id("alice@contoso.com");
    let id_literal = format_azure_devops_identity_record_id(literal_sha_key);
    let id_gl = format_gitlab_identity_record_id(77, &long_gl_user);
    assert!(id_1.starts_with("azure_devops_identity:sha256:"));
    assert_eq!(id_1.len(), 93);
    assert_ne!(id_1, id_2);
    assert_eq!(id_short, "azure_devops_identity:alice@contoso.com");
    assert!(id_literal.starts_with("azure_devops_identity:sha256:"));
    assert!(id_gl.starts_with("gitlab_identity:77:sha256:"));

    // Preview emits every due record ID within MAX_RECORD_ID_LEN (256 chars).
    let (st, preview) = send_json(
        &app,
        Method::GET,
        "/api/retention/preview?evidenceClass=people_records",
        &operator,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{preview}");
    let preview_items = preview["eligible"].as_array().unwrap();
    for item in preview_items {
        let rid = item["recordId"].as_str().unwrap();
        assert!(
            rid.chars().count() <= MAX_RECORD_ID_LEN,
            "preview recordId exceeds MAX_RECORD_ID_LEN: {rid}"
        );
    }
    assert!(
        preview["held"].as_array().unwrap().is_empty(),
        "no holds placed yet: {preview}"
    );
    let preview_ids: BTreeSet<&str> = preview_items
        .iter()
        .filter_map(|item| item["recordId"].as_str())
        .collect();
    assert_eq!(
        preview_ids,
        BTreeSet::from([
            id_1.as_str(),
            id_2.as_str(),
            id_short.as_str(),
            id_literal.as_str(),
            id_gl.as_str(),
        ]),
        "{preview}"
    );

    // Place legal holds on compact `id_2` and plain `id_short`.
    let (st, hold_2) = send_json(
        &app,
        Method::POST,
        "/api/retention/legal-holds",
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "b75c-56-hold-2",
            "evidenceClass": "people_records",
            "recordId": id_2,
            "title": "Hold 254-char ADO identity #2",
            "reason": "Litigation hold on max-length identity",
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{hold_2}");
    let hold_2_id = hold_2["hold"]["id"].as_str().unwrap().to_owned();

    let (st, hold_short) = send_json(
        &app,
        Method::POST,
        "/api/retention/legal-holds",
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "b75c-56-hold-short",
            "evidenceClass": "people_records",
            "recordId": id_short,
            "title": "Hold short ADO identity",
            "reason": "Verify canonicality anti-bypass",
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{hold_short}");

    // Per-record status resolves compact ID and reports the legal hold blocker.
    let (st, status_2) = send_json(
        &app,
        Method::GET,
        &format!("/api/retention/records/people_records/{id_2}/status"),
        &operator,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{status_2}");
    assert!(
        status_2["blockers"]
            .as_array()
            .unwrap()
            .iter()
            .any(|b| b["kind"] == "legal_hold"),
        "{status_2}"
    );

    // Canonicality anti-bypass: targeting short key `"alice@contoso.com"` via hashed `:sha256:`
    // MUST return 404 across status, legal holds, and DSR erasure so holds cannot be bypassed.
    let spoofed_short_hash = format!(
        "azure_devops_identity:sha256:{}",
        sha256_hex(b"alice@contoso.com")
    );
    let (st, spoof_status) = send_json(
        &app,
        Method::GET,
        &format!("/api/retention/records/people_records/{spoofed_short_hash}/status"),
        &operator,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::NOT_FOUND, "{spoof_status}");

    let (st, spoof_hold) = send_json(
        &app,
        Method::POST,
        "/api/retention/legal-holds",
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "b75c-56-spoof-hold",
            "evidenceClass": "people_records",
            "recordId": spoofed_short_hash,
            "title": "Non-canonical hold",
            "reason": "Must reject hashed form for short key",
        })),
    )
    .await;
    assert_eq!(st, StatusCode::NOT_FOUND, "{spoof_hold}");

    let (st, dsr) = send_json(
        &app,
        Method::POST,
        "/api/data-subject-requests",
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "b75c-56-dsr",
            "receivedOn": "2026-01-10",
            "intakeChannel": "email",
            "processingRole": "controller",
            "requesterType": "employee",
            "requestTypes": ["erasure"],
            "summary": "Erase compact ADO identity",
            "ownerMemberId": "operator",
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{dsr}");
    let dsr_id = dsr["request"]["id"].as_str().unwrap();

    let (st, spoof_dsr) = send_json(
        &app,
        Method::POST,
        &format!("/api/data-subject-requests/{dsr_id}/erasure/execute"),
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "b75c-56-dsr-spoof",
            "targets": [{
                "evidenceClass": "people_records",
                "recordId": spoofed_short_hash,
            }],
        })),
    )
    .await;
    assert_eq!(st, StatusCode::NOT_FOUND, "{spoof_dsr}");

    // Retention run deletes unheld `id_1`, `id_literal`, and `id_gl`, leaving held `id_2` and
    // `id_short` intact in PostgreSQL with compact tombstones fitting MAX_RECORD_ID_LEN.
    let (st, run_resp) = send_json(
        &app,
        Method::POST,
        "/api/retention/run",
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "b75c-56-run",
            "evidenceClass": "people_records",
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{run_resp}");
    assert_eq!(run_resp["deletedCount"], 3, "{run_resp}");
    assert_eq!(run_resp["heldCount"], 2, "{run_resp}");

    let remaining_ado: BTreeSet<String> = sqlx::query_scalar(
        "SELECT identity_key FROM azure_devops_identities WHERE workspace_id = $1",
    )
    .bind(&workspace)
    .fetch_all(&pool)
    .await
    .unwrap()
    .into_iter()
    .collect();
    assert_eq!(
        remaining_ado,
        BTreeSet::from(["alice@contoso.com".to_owned(), long_email_2.clone()])
    );
    let remaining_gl: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM gitlab_project_identities WHERE workspace_id = $1",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(remaining_gl, 0);

    let (st, tomb_page) = send_json(
        &app,
        Method::GET,
        "/api/retention/tombstones?evidenceClass=people_records",
        &operator,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{tomb_page}");
    let tomb_ids: BTreeSet<&str> = tomb_page["tombstones"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|t| t["recordId"].as_str())
        .collect();
    assert_eq!(
        tomb_ids,
        BTreeSet::from([id_1.as_str(), id_literal.as_str(), id_gl.as_str()]),
        "{tomb_page}"
    );
    for rid in &tomb_ids {
        assert!(rid.chars().count() <= MAX_RECORD_ID_LEN);
    }

    // Release hold on `id_2` and erase it via DSR using its compact record ID.
    let (st, rel) = send_json(
        &app,
        Method::POST,
        &format!("/api/retention/legal-holds/{hold_2_id}/release"),
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "b75c-56-rel-2",
            "reason": "Release hold before DSR erasure",
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{rel}");

    let (st, dsr_ok) = send_json(
        &app,
        Method::POST,
        &format!("/api/data-subject-requests/{dsr_id}/erasure/execute"),
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "b75c-56-dsr-ok",
            "targets": [{
                "evidenceClass": "people_records",
                "recordId": id_2,
            }],
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{dsr_ok}");
    assert_eq!(dsr_ok["tombstones"][0]["recordId"], id_2, "{dsr_ok}");

    let final_ado: Vec<String> = sqlx::query_scalar(
        "SELECT identity_key FROM azure_devops_identities WHERE workspace_id = $1",
    )
    .bind(&workspace)
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(final_ado, vec!["alice@contoso.com".to_owned()]);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn b75c_356_48_activity_filter_accepts_retention_scheduler_actor() {
    let _job_guard = JOB_RUN_ONCE_GUARD.read().await;
    let pool = test_pool().await;
    let (_dir, store, app) = build_signed_app(pool.clone());
    let workspace = access::random_token().unwrap();
    let operator = sign_in_as(&pool, &app, &workspace, "operator", Role::Operator, &[]).await;

    insert_check_with_observation(
        &pool,
        &workspace,
        "chk-b75c-48",
        "2025-01-01T00:00:00Z",
        "Expired check for retention scheduler actor filter test",
    )
    .await;

    // Configure 1-day retention (creates a human operator `retention_rule_updated` event).
    let (st, rule) = send_json(
        &app,
        Method::PUT,
        "/api/retention/rules/connector_receipts",
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "retentionDays": 1,
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{rule}");

    // Execute a scheduled retention run attributed to `SYSTEM_RETENTION_ACTOR`.
    let outcome = execute_retention_run(
        &pool,
        Some(&store),
        ExecuteRunParams {
            workspace_id: &workspace,
            actor_member_id: SYSTEM_RETENTION_ACTOR,
            trigger: DeletionTrigger::Schedule,
            evidence_class: Some(EvidenceRetentionClass::ConnectorReceipts),
            reason: None,
            request_id: None,
            request_digest: None,
        },
    )
    .await
    .unwrap();
    assert_eq!(outcome.deleted_count, 1);

    // Filter Workspace Activity by `actor=system:retention-scheduler` -> 200 with ONLY scheduled event.
    let (st, filtered) = send_json(
        &app,
        Method::GET,
        "/api/workspace/activity?actor=system:retention-scheduler",
        &operator,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{filtered}");
    let events = filtered["events"].as_array().unwrap();
    assert_eq!(events.len(), 1, "{filtered}");
    assert_eq!(events[0]["kind"], "retention_run_completed", "{filtered}");
    assert_eq!(events[0]["memberId"], SYSTEM_RETENTION_ACTOR, "{filtered}");

    // Text search for the UI label `"Retention scheduler"` matches the scheduled run event.
    let (st, searched) = send_json(
        &app,
        Method::GET,
        "/api/workspace/activity?q=Retention%20scheduler",
        &operator,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{searched}");
    assert!(
        searched["events"]
            .as_array()
            .unwrap()
            .iter()
            .any(|e| e["kind"] == "retention_run_completed"
                && e["memberId"] == SYSTEM_RETENTION_ACTOR),
        "{searched}"
    );

    // CSV export accepts `actor=system:retention-scheduler` and renders "Retention scheduler".
    let (st, _, csv_bytes) = raw_request(
        &app,
        Method::GET,
        "/api/workspace/activity/export?format=csv&actor=system:retention-scheduler",
        &operator,
        None,
        Vec::new(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let csv = String::from_utf8(csv_bytes).unwrap();
    assert!(csv.contains(SYSTEM_RETENTION_ACTOR), "{csv}");
    assert!(csv.contains("Retention scheduler"), "{csv}");
    assert!(!csv.contains("retention_rule_updated"), "{csv}");

    // Unknown `system:*` actors must still be rejected with 400 invalid_request.
    let (st, bad_actor) = send_json(
        &app,
        Method::GET,
        "/api/workspace/activity?actor=system:bogus",
        &operator,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST, "{bad_actor}");
    assert_eq!(bad_actor["error"], "invalid_request", "{bad_actor}");

    let (st, bad_export) = send_json(
        &app,
        Method::GET,
        "/api/workspace/activity/export?format=csv&actor=system:bogus",
        &operator,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST, "{bad_export}");
    assert_eq!(bad_export["error"], "invalid_request", "{bad_export}");
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn b75c_356_45b_retention_vs_0162_code_host_writers_no_deadlock() {
    let _job_guard = JOB_RUN_ONCE_GUARD.read().await;
    let pool = test_pool().await;
    let (_dir, _store, app) = build_signed_app(pool.clone());
    let workspace = access::random_token().unwrap();
    let operator = sign_in_as(&pool, &app, &workspace, "operator", Role::Operator, &[]).await;

    let (st, rule) = send_json(
        &app,
        Method::PUT,
        "/api/retention/rules/people_records",
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "retentionDays": 1,
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{rule}");

    let old_ts = "2025-01-01T00:00:00Z";

    // --- Sub-case 1: Azure DevOps PR.4 -> PR.5 canonical lock order ---
    // Seed reversed physical order: `key-z@ado.test` before `key-a@ado.test`.
    sqlx::query(
        "INSERT INTO azure_devops_identities (workspace_id, identity_key, last_seen_at)
         VALUES ($1, 'key-z@ado.test', $2::timestamptz), ($1, 'key-a@ado.test', $2::timestamptz)",
    )
    .bind(&workspace)
    .bind(old_ts)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO azure_devops_pr_authors
             (workspace_id, repository_id, pull_request_id, created_by_unique_name, updated_at)
         VALUES ($1, 'repo-a', 1, 'key-a@ado.test', $2::timestamptz)",
    )
    .bind(&workspace)
    .bind(old_ts)
    .execute(&pool)
    .await
    .unwrap();

    // 1A: `purge_org_data` locks PR.4 ('key-a' -> 'key-z') BEFORE PR.5 ('repo-a', 1).
    let mut tx_h = pool.begin().await.unwrap();
    let holder_pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *tx_h)
        .await
        .unwrap();
    sqlx::query(
        "SELECT 1 FROM azure_devops_identities
         WHERE workspace_id = $1 AND identity_key = 'key-a@ado.test' FOR UPDATE",
    )
    .bind(&workspace)
    .execute(&mut *tx_h)
    .await
    .unwrap();

    let w_pool = pool.clone();
    let w_ws = workspace.clone();
    let purge_ado_task = tokio::spawn(async move {
        let mut tx = w_pool.begin().await?;
        open_compliance_azure_devops::azure_devops::store::purge_org_data(&mut tx, &w_ws).await?;
        tx.commit().await
    });
    assert!(
        wait_for_pg_blocker(&pool, holder_pid, &purge_ado_task).await,
        "ADO purge_org_data must lock key-a@ado.test first in ascending COLLATE C order"
    );
    sqlx::query(
        "SELECT 1 FROM azure_devops_identities
         WHERE workspace_id = $1 AND identity_key = 'key-z@ado.test' FOR UPDATE",
    )
    .bind(&workspace)
    .execute(&mut *tx_h)
    .await
    .unwrap();
    sqlx::query(
        "SELECT 1 FROM azure_devops_pr_authors
         WHERE workspace_id = $1 AND repository_id = 'repo-a' AND pull_request_id = 1 FOR UPDATE",
    )
    .bind(&workspace)
    .execute(&mut *tx_h)
    .await
    .unwrap();
    tx_h.commit().await.unwrap();
    purge_ado_task.await.unwrap().unwrap();

    // 1B: `record_known_identities_for_test` given reversed `[z, a]` locks `'key-a'` before `'key-z'`.
    sqlx::query(
        "INSERT INTO azure_devops_identities (workspace_id, identity_key, last_seen_at)
         VALUES ($1, 'key-z@ado.test', $2::timestamptz), ($1, 'key-a@ado.test', $2::timestamptz)",
    )
    .bind(&workspace)
    .bind(old_ts)
    .execute(&pool)
    .await
    .unwrap();
    let mut tx_h = pool.begin().await.unwrap();
    let holder_pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *tx_h)
        .await
        .unwrap();
    sqlx::query(
        "SELECT 1 FROM azure_devops_identities
         WHERE workspace_id = $1 AND identity_key = 'key-a@ado.test' FOR UPDATE",
    )
    .bind(&workspace)
    .execute(&mut *tx_h)
    .await
    .unwrap();

    let w_pool = pool.clone();
    let w_ws = workspace.clone();
    let upsert_ado_task = tokio::spawn(async move {
        let mut tx = w_pool.begin().await?;
        open_compliance_azure_devops::azure_devops::store::record_known_identities_for_test(
            &mut tx,
            &w_ws,
            &[
                (None, Some("key-z@ado.test"), None),
                (None, Some("key-a@ado.test"), None),
            ],
        )
        .await?;
        tx.commit().await
    });
    assert!(
        wait_for_pg_blocker(&pool, holder_pid, &upsert_ado_task).await,
        "ADO record_known_identities must sort keys so key-a@ado.test is locked before key-z@ado.test"
    );
    sqlx::query(
        "SELECT 1 FROM azure_devops_identities
         WHERE workspace_id = $1 AND identity_key = 'key-z@ado.test' FOR UPDATE",
    )
    .bind(&workspace)
    .execute(&mut *tx_h)
    .await
    .unwrap();
    tx_h.commit().await.unwrap();
    upsert_ado_task.await.unwrap().unwrap();

    // Clean ADO rows before GitLab sub-case so `execute_retention_run_in_tx(PeopleRecords)` hits
    // GitLab PR.7 (2, 'zoe') first.
    sqlx::query("DELETE FROM azure_devops_identities WHERE workspace_id = $1")
        .bind(&workspace)
        .execute(&pool)
        .await
        .unwrap();

    // --- Sub-case 2: GitLab PR.7 -> PR.8 -> PR.9 numeric project_id order (2 < 10) ---
    sqlx::query(
        "INSERT INTO gitlab_connections
             (workspace_id, base_url, disconnected_at, connected_by_member_id)
         VALUES ($1, 'https://old.gitlab.example', statement_timestamp(), 'operator')",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();

    let seed_gitlab = |pool: PgPool, ws: String| async move {
        sqlx::query(
            "INSERT INTO gitlab_project_identities
                 (workspace_id, project_id, username_lower, gitlab_user_id, username, last_seen_at)
             VALUES ($1, 10, 'alice', 10, 'alice', $2::timestamptz),
                    ($1, 2, 'zoe', 2, 'zoe', $2::timestamptz)",
        )
        .bind(&ws)
        .bind(old_ts)
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO gitlab_observed_mrs
                 (workspace_id, project_id, merge_request_iid, author_user_id, author_username, updated_at)
             VALUES ($1, 10, 1, 10, 'alice', $2::timestamptz),
                    ($1, 2, 5, 2, 'zoe', $2::timestamptz)",
        )
        .bind(&ws)
        .bind(old_ts)
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO gitlab_retrospective_approvals
                 (workspace_id, project_id, merge_request_iid, approver_member_id,
                  approver_gitlab_username, approved_at, reason)
             VALUES ($1, 2, 5, 'operator', 'zoe', $2::timestamptz, 'Emergency hotfix')",
        )
        .bind(&ws)
        .bind(old_ts)
        .execute(&pool)
        .await
        .unwrap();
    };
    seed_gitlab(pool.clone(), workspace.clone()).await;

    // 2A: `execute_retention_run_in_tx(PeopleRecords)` locks PR.7 (2, 'zoe') BEFORE (10, 'alice'),
    // PR.8, and PR.9 (proving numeric `project_id` ordering via `CanonicalLockKey`).
    let mut tx_h = pool.begin().await.unwrap();
    let holder_pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *tx_h)
        .await
        .unwrap();
    sqlx::query(
        "SELECT 1 FROM gitlab_project_identities
         WHERE workspace_id = $1 AND project_id = 2 AND username_lower = 'zoe' FOR UPDATE",
    )
    .bind(&workspace)
    .execute(&mut *tx_h)
    .await
    .unwrap();

    let r_pool = pool.clone();
    let r_ws = workspace.clone();
    let ret_gl_task = tokio::spawn(async move {
        let mut tx = r_pool.begin().await.unwrap();
        let outcome = execute_retention_run_in_tx(
            &mut tx,
            ExecuteRunParams {
                workspace_id: &r_ws,
                actor_member_id: "operator",
                trigger: DeletionTrigger::Manual,
                evidence_class: Some(EvidenceRetentionClass::PeopleRecords),
                reason: Some("Cycle b GitLab canonical order check"),
                request_id: Some("b75c-45b-gl-ret"),
                request_digest: Some(&[4u8; 32]),
            },
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
        outcome
    });
    assert!(
        wait_for_pg_blocker(&pool, holder_pid, &ret_gl_task).await,
        "retention run must lock numeric project_id=2 before project_id=10, PR.8, and PR.9"
    );
    sqlx::query(
        "SELECT 1 FROM gitlab_project_identities
         WHERE workspace_id = $1 AND project_id = 10 AND username_lower = 'alice' FOR UPDATE",
    )
    .bind(&workspace)
    .execute(&mut *tx_h)
    .await
    .unwrap();
    sqlx::query(
        "SELECT 1 FROM gitlab_observed_mrs
         WHERE workspace_id = $1 AND project_id = 2 AND merge_request_iid = 5 FOR UPDATE",
    )
    .bind(&workspace)
    .execute(&mut *tx_h)
    .await
    .unwrap();
    sqlx::query(
        "SELECT 1 FROM gitlab_retrospective_approvals
         WHERE workspace_id = $1 AND project_id = 2 AND merge_request_iid = 5 FOR UPDATE",
    )
    .bind(&workspace)
    .execute(&mut *tx_h)
    .await
    .unwrap();
    tx_h.commit().await.unwrap();
    let ret_outcome = ret_gl_task.await.unwrap();
    assert_eq!(ret_outcome.deleted_count, 5);

    // 2B: `sync_observed_projects_for_test` given reversed `[project 10, project 2]` flushes
    // PR.7 (2, 'zoe') BEFORE PR.7 (10, 'alice') and BEFORE PR.8 (`gitlab_observed_mrs`).
    seed_gitlab(pool.clone(), workspace.clone()).await;
    let mut tx_h = pool.begin().await.unwrap();
    let holder_pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *tx_h)
        .await
        .unwrap();
    sqlx::query(
        "SELECT 1 FROM gitlab_project_identities
         WHERE workspace_id = $1 AND project_id = 2 AND username_lower = 'zoe' FOR UPDATE",
    )
    .bind(&workspace)
    .execute(&mut *tx_h)
    .await
    .unwrap();

    let w_pool = pool.clone();
    let w_ws = workspace.clone();
    let sync_gl_task = tokio::spawn(async move {
        let mut tx = w_pool.begin().await?;
        open_compliance_gitlab::gitlab::store::sync_observed_projects_for_test(
            &mut tx,
            &w_ws,
            &[(10, 10, "alice"), (2, 2, "zoe")],
            &[(10, 1, 10, "alice"), (2, 5, 2, "zoe")],
        )
        .await?;
        tx.commit().await
    });
    assert!(
        wait_for_pg_blocker(&pool, holder_pid, &sync_gl_task).await,
        "GitLab multi-project flush must sort PR.7 before PR.8 with project_id=2 before 10"
    );
    sqlx::query(
        "SELECT 1 FROM gitlab_project_identities
         WHERE workspace_id = $1 AND project_id = 10 AND username_lower = 'alice' FOR UPDATE",
    )
    .bind(&workspace)
    .execute(&mut *tx_h)
    .await
    .unwrap();
    sqlx::query(
        "SELECT 1 FROM gitlab_observed_mrs
         WHERE workspace_id = $1 AND project_id = 2 AND merge_request_iid = 5 FOR UPDATE",
    )
    .bind(&workspace)
    .execute(&mut *tx_h)
    .await
    .unwrap();
    tx_h.commit().await.unwrap();
    sync_gl_task.await.unwrap().unwrap();

    // 2C: `save_connection_for_test` disconnected target-switch purge locks PR.7 (2, 'zoe') BEFORE
    // PR.7 (10, 'alice'), PR.8, and PR.9.
    let mut tx_h = pool.begin().await.unwrap();
    let holder_pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *tx_h)
        .await
        .unwrap();
    sqlx::query(
        "SELECT 1 FROM gitlab_project_identities
         WHERE workspace_id = $1 AND project_id = 2 AND username_lower = 'zoe' FOR UPDATE",
    )
    .bind(&workspace)
    .execute(&mut *tx_h)
    .await
    .unwrap();

    let w_pool = pool.clone();
    let w_ws = workspace.clone();
    let switch_gl_task = tokio::spawn(async move {
        let mut tx = w_pool.begin().await?;
        let member = access::Member {
            workspace_id: w_ws,
            member_id: "operator".to_owned(),
            role: Role::Operator,
            presets: Vec::new(),
        };
        let saved = open_compliance_gitlab::gitlab::store::save_connection_for_test(
            &mut tx,
            &member,
            "https://new.gitlab.example",
            b"sealed-token",
        )
        .await?;
        tx.commit().await?;
        Ok::<bool, sqlx::Error>(saved)
    });
    assert!(
        wait_for_pg_blocker(&pool, holder_pid, &switch_gl_task).await,
        "GitLab target-switch purge must lock PR.7 (2, 'zoe') first"
    );
    sqlx::query(
        "SELECT 1 FROM gitlab_project_identities
         WHERE workspace_id = $1 AND project_id = 10 AND username_lower = 'alice' FOR UPDATE",
    )
    .bind(&workspace)
    .execute(&mut *tx_h)
    .await
    .unwrap();
    sqlx::query(
        "SELECT 1 FROM gitlab_observed_mrs
         WHERE workspace_id = $1 AND project_id = 2 AND merge_request_iid = 5 FOR UPDATE",
    )
    .bind(&workspace)
    .execute(&mut *tx_h)
    .await
    .unwrap();
    sqlx::query(
        "SELECT 1 FROM gitlab_retrospective_approvals
         WHERE workspace_id = $1 AND project_id = 2 AND merge_request_iid = 5 FOR UPDATE",
    )
    .bind(&workspace)
    .execute(&mut *tx_h)
    .await
    .unwrap();
    tx_h.commit().await.unwrap();
    assert!(switch_gl_task.await.unwrap().unwrap());

    // --- Sub-case 3: Bitbucket PR.6 stale-delete pre-lock + L3(S, PR) -> L4(PR.6) + purge ---
    sqlx::query(
        "INSERT INTO bitbucket_workspace_identities
             (workspace_id, user_uuid, account_id, display_name, last_seen_at)
         VALUES ($1, '{zzzz-2}', 'acc-z', 'Zoe', $2::timestamptz),
                ($1, '{aaaa-1}', 'acc-a', 'Alice', $2::timestamptz)",
    )
    .bind(&workspace)
    .bind(old_ts)
    .execute(&pool)
    .await
    .unwrap();

    // 3A: `sync_workspace_identities_for_test` keeping `{zzzz-2}` and pruning stale `{aaaa-1}`
    // pre-locks existing rows in ascending `user_uuid COLLATE "C"` order (`{aaaa-1}` BEFORE `{zzzz-2}`).
    let mut tx_h = pool.begin().await.unwrap();
    let holder_pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *tx_h)
        .await
        .unwrap();
    sqlx::query(
        "SELECT 1 FROM bitbucket_workspace_identities
         WHERE workspace_id = $1 AND user_uuid = '{aaaa-1}' FOR UPDATE",
    )
    .bind(&workspace)
    .execute(&mut *tx_h)
    .await
    .unwrap();

    let w_pool = pool.clone();
    let w_ws = workspace.clone();
    let sync_bb_task = tokio::spawn(async move {
        let mut tx = w_pool.begin().await?;
        open_compliance_bitbucket::bitbucket::test_support::sync_workspace_identities_for_test(
            &mut tx,
            &w_ws,
            &[(
                "{zzzz-2}".to_owned(),
                Some("acc-z".to_owned()),
                Some("Zoe".to_owned()),
            )],
            true,
        )
        .await?;
        tx.commit().await
    });
    assert!(
        wait_for_pg_blocker(&pool, holder_pid, &sync_bb_task).await,
        "Bitbucket sync must pre-lock stale {{aaaa-1}} before upserting kept {{zzzz-2}}"
    );
    sqlx::query(
        "SELECT 1 FROM bitbucket_workspace_identities
         WHERE workspace_id = $1 AND user_uuid = '{zzzz-2}' FOR UPDATE",
    )
    .bind(&workspace)
    .execute(&mut *tx_h)
    .await
    .unwrap();
    tx_h.commit().await.unwrap();
    sync_bb_task.await.unwrap().unwrap();

    let remaining_bb: Vec<String> = sqlx::query_scalar(
        "SELECT user_uuid FROM bitbucket_workspace_identities
         WHERE workspace_id = $1 ORDER BY user_uuid COLLATE \"C\" ASC",
    )
    .bind(&workspace)
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(remaining_bb, vec!["{zzzz-2}".to_owned()]);

    // 3B: `sync_workspace_identities_for_test` takes `L3(S, PR)` BEFORE pre-locking PR.6 rows so
    // it cannot invert against `rules::update_rule(PeopleRecords)` (`L3(X, PR) -> L4(PR.6)`).
    sqlx::query(
        "INSERT INTO bitbucket_workspace_identities
             (workspace_id, user_uuid, account_id, display_name, last_seen_at)
         VALUES ($1, '{aaaa-1}', 'acc-a', 'Alice', $2::timestamptz)",
    )
    .bind(&workspace)
    .bind(old_ts)
    .execute(&pool)
    .await
    .unwrap();

    let mut tx_r = pool.begin().await.unwrap();
    let holder_pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *tx_r)
        .await
        .unwrap();
    sqlx::query(
        "SELECT pg_advisory_xact_lock(
             hashtextextended('evidence-retention-rule:' || $1 || ':people_records', 0)
         )",
    )
    .bind(&workspace)
    .execute(&mut *tx_r)
    .await
    .unwrap();

    let w_pool = pool.clone();
    let w_ws = workspace.clone();
    let sync_bb_l3_task = tokio::spawn(async move {
        let mut tx = w_pool.begin().await?;
        open_compliance_bitbucket::bitbucket::test_support::sync_workspace_identities_for_test(
            &mut tx,
            &w_ws,
            &[(
                "{zzzz-2}".to_owned(),
                Some("acc-z".to_owned()),
                Some("Zoe".to_owned()),
            )],
            true,
        )
        .await?;
        tx.commit().await
    });
    assert!(
        wait_for_pg_blocker(&pool, holder_pid, &sync_bb_l3_task).await,
        "Bitbucket sync must wait on L3(S, people_records) before taking FOR UPDATE on PR.6"
    );
    sqlx::query(
        "SELECT 1 FROM bitbucket_workspace_identities
         WHERE workspace_id = $1
         ORDER BY user_uuid COLLATE \"C\" ASC
         FOR NO KEY UPDATE",
    )
    .bind(&workspace)
    .execute(&mut *tx_r)
    .await
    .unwrap();
    tx_r.commit().await.unwrap();
    sync_bb_l3_task.await.unwrap().unwrap();

    // 3C: `purge_target_data_for_test` locks `{aaaa-1}` BEFORE `{zzzz-2}` in ascending COLLATE C order.
    sqlx::query(
        "INSERT INTO bitbucket_workspace_identities
             (workspace_id, user_uuid, account_id, display_name, last_seen_at)
         VALUES ($1, '{aaaa-1}', 'acc-a', 'Alice', $2::timestamptz)",
    )
    .bind(&workspace)
    .bind(old_ts)
    .execute(&pool)
    .await
    .unwrap();

    let mut tx_h = pool.begin().await.unwrap();
    let holder_pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *tx_h)
        .await
        .unwrap();
    sqlx::query(
        "SELECT 1 FROM bitbucket_workspace_identities
         WHERE workspace_id = $1 AND user_uuid = '{aaaa-1}' FOR UPDATE",
    )
    .bind(&workspace)
    .execute(&mut *tx_h)
    .await
    .unwrap();

    let w_pool = pool.clone();
    let w_ws = workspace.clone();
    let purge_bb_task = tokio::spawn(async move {
        let mut tx = w_pool.begin().await?;
        open_compliance_bitbucket::bitbucket::test_support::purge_target_data_for_test(
            &mut tx, &w_ws,
        )
        .await?;
        tx.commit().await
    });
    assert!(
        wait_for_pg_blocker(&pool, holder_pid, &purge_bb_task).await,
        "Bitbucket purge_target_data must lock {{aaaa-1}} before {{zzzz-2}}"
    );
    sqlx::query(
        "SELECT 1 FROM bitbucket_workspace_identities
         WHERE workspace_id = $1 AND user_uuid = '{zzzz-2}' FOR UPDATE",
    )
    .bind(&workspace)
    .execute(&mut *tx_h)
    .await
    .unwrap();
    tx_h.commit().await.unwrap();
    purge_bb_task.await.unwrap().unwrap();

    let bb_after_purge: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM bitbucket_workspace_identities WHERE workspace_id = $1",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(bb_after_purge, 0);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn b75c_356_45_github_window_store_record_canonical_lock_order_no_deadlock() {
    use std::num::NonZeroU64;

    let _job_guard = JOB_RUN_ONCE_GUARD.read().await;
    let pool = test_pool().await;
    let (_dir, store, app) = build_signed_app(pool.clone());
    let workspace = access::random_token().unwrap();
    let _operator = sign_in_as(&pool, &app, &workspace, "operator", Role::Operator, &[]).await;

    let installation_id = NonZeroU64::new(77).unwrap();
    let repo_id = NonZeroU64::new(901).unwrap();
    let repo = crate::github_transport::Repository {
        owner: "acme",
        name: "lock-order-repo",
    };
    let pr_a = NonZeroU64::new(101).unwrap();
    let pr_b = NonZeroU64::new(102).unwrap();

    // Pre-insert both captures so both rows already exist in `checks` and take `FOR SHARE` on
    // re-capture inside `github_window_store::record`.
    let mut seed_tx = pool.begin().await.unwrap();
    let cap_a = crate::github_store::store_capture(
        &mut seed_tx,
        Some(&store),
        &workspace,
        &repo,
        pr_a,
        deterministic_github_capture(),
    )
    .await
    .unwrap();
    let cap_b = crate::github_store::store_capture(
        &mut seed_tx,
        Some(&store),
        &workspace,
        &repo,
        pr_b,
        deterministic_github_capture(),
    )
    .await
    .unwrap();
    seed_tx.commit().await.unwrap();

    // Order the input captures in REVERSE `COLLATE "C"` `check_id` order (`id_high` before
    // `id_low`) so unsorted capture writes would lock `id_high` first and deadlock against a
    // `retest`-order locker holding `id_low` and requesting `id_high`.
    let ((pr_low, id_low), (pr_high, id_high)) = if cap_a.check_id < cap_b.check_id {
        ((pr_a, cap_a.check_id), (pr_b, cap_b.check_id))
    } else {
        ((pr_b, cap_b.check_id), (pr_a, cap_a.check_id))
    };
    assert!(id_low < id_high);

    // --- Sub-case 1: `retest`-order lock (`id_low` then `id_high`) vs reversed window record ---
    let mut tx_retest = pool.begin().await.unwrap();
    let pid_retest: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *tx_retest)
        .await
        .unwrap();
    sqlx::query("SELECT id FROM checks WHERE workspace_id = $1 AND id = $2 FOR UPDATE")
        .bind(&workspace)
        .bind(&id_low)
        .fetch_one(&mut *tx_retest)
        .await
        .unwrap();

    let t0 = DateTime::from_timestamp(1_764_000_000, 0).unwrap();
    let t1 = DateTime::from_timestamp(1_764_003_600, 0).unwrap();
    let t2 = DateTime::from_timestamp(1_764_007_200, 0).unwrap();

    let win_pool = pool.clone();
    let win_store = store.clone();
    let win_ws = workspace.clone();
    let win_task = tokio::spawn(async move {
        let mut tx = win_pool.begin().await.unwrap();
        let outcome = crate::github_window_store::record(
            &mut tx,
            Some(&win_store),
            &win_ws,
            installation_id,
            &crate::github_transport::Repository {
                owner: "acme",
                name: "lock-order-repo",
            },
            t0..t1,
            crate::github_transport::WindowCaptures {
                repository_id: repo_id,
                captures: vec![
                    (pr_high, deterministic_github_capture()),
                    (pr_low, deterministic_github_capture()),
                ],
                failure: None,
                fits_before: None,
            },
        )
        .await
        .expect("github_window_store::record must not deadlock against retest lock order");
        tx.commit().await.unwrap();
        outcome
    });

    assert!(
        wait_for_pg_blocker(&pool, pid_retest, &win_task).await,
        "github_window_store::record must pre-lock id_low before id_high in COLLATE \"C\" order"
    );

    // Request `id_high` while `win_task` waits on `id_low`. Without canonical pre-locking,
    // `win_task` already holds `id_high FOR SHARE` and PostgreSQL immediately raises 40P01!
    let locked_high: String =
        sqlx::query_scalar("SELECT id FROM checks WHERE workspace_id = $1 AND id = $2 FOR UPDATE")
            .bind(&workspace)
            .bind(&id_high)
            .fetch_one(&mut *tx_retest)
            .await
            .expect("canonical CR.0 pre-lock must prevent 40P01 with github_window_store::record");
    assert_eq!(locked_high, id_high);
    tx_retest.commit().await.unwrap();

    let outcome = win_task.await.unwrap();
    assert!(outcome.complete);
    // Original PR-number input order must be preserved in `outcome.check_ids` and the DB row.
    assert_eq!(outcome.check_ids, vec![id_high.clone(), id_low.clone()]);
    let persisted_ids: Vec<String> = sqlx::query_scalar(
        "SELECT check_ids FROM github_collection_runs
         WHERE workspace_id = $1 ORDER BY id DESC LIMIT 1",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(persisted_ids, vec![id_high.clone(), id_low.clone()]);

    // --- Sub-case 2: retention L2(X, connector_receipts) blocks github_window_store::record ---
    let mut tx_ret = pool.begin().await.unwrap();
    let pid_ret: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *tx_ret)
        .await
        .unwrap();
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1, 0))")
        .bind(format!(
            "evidence-retention-lifecycle:{workspace}:connector_receipts"
        ))
        .execute(&mut *tx_ret)
        .await
        .unwrap();

    let win_pool2 = pool.clone();
    let win_store2 = store.clone();
    let win_ws2 = workspace.clone();
    let win_task2 = tokio::spawn(async move {
        let mut tx = win_pool2.begin().await.unwrap();
        let outcome = crate::github_window_store::record(
            &mut tx,
            Some(&win_store2),
            &win_ws2,
            installation_id,
            &crate::github_transport::Repository {
                owner: "acme",
                name: "lock-order-repo",
            },
            t1..t2,
            crate::github_transport::WindowCaptures {
                repository_id: repo_id,
                captures: vec![
                    (pr_high, deterministic_github_capture()),
                    (pr_low, deterministic_github_capture()),
                ],
                failure: None,
                fits_before: None,
            },
        )
        .await
        .expect("github_window_store::record must complete once retention releases L2(X, CR)");
        tx.commit().await.unwrap();
        outcome
    });

    assert!(
        wait_for_pg_blocker(&pool, pid_ret, &win_task2).await,
        "github_window_store::record must acquire L2(S, CR) before locking checks"
    );
    tx_ret.commit().await.unwrap();

    let outcome2 = win_task2.await.unwrap();
    assert!(outcome2.complete);
    assert_eq!(outcome2.check_ids, vec![id_high, id_low]);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL"]
async fn b75d_356_61_github_remediation_checks_before_remediation_tasks_no_deadlock() {
    use std::num::NonZeroU64;

    let _job_guard = JOB_RUN_ONCE_GUARD.read().await;
    let pool = test_pool().await;
    let (_dir, store, app) = build_signed_app(pool.clone());
    let workspace = access::random_token().unwrap();
    let operator = sign_in_as(&pool, &app, &workspace, "operator", Role::Operator, &[]).await;
    let approver = sign_in_as(&pool, &app, &workspace, "approver", Role::Operator, &[]).await;

    let mut seed_tx = pool.begin().await.unwrap();
    crate::github_schedule_store::configure(
        &mut seed_tx,
        &workspace,
        Some(crate::github_schedule_store::Scope {
            installation_id: NonZeroU64::new(2).unwrap(),
            repository_id: NonZeroU64::new(51).unwrap(),
        }),
        24,
        true,
    )
    .await
    .unwrap();

    let head = "abcdef0123abcdef0123abcdef0123abcdef0123";
    let failed_snapshot = serde_json::from_value(json!({
        "authorId": 1,
        "mergedAt": "2026-01-01T12:00:00Z",
        "headSha": head,
        "reviewsComplete": true,
        "dismissalHistoryComplete": true,
        "reviews": [],
        "dismissals": [],
    }))
    .unwrap();
    let failed_capture = crate::github_store::store_capture(
        &mut seed_tx,
        Some(&store),
        &workspace,
        &crate::github_transport::Repository {
            owner: "example",
            name: "b75d-61-repo",
        },
        NonZeroU64::new(20).unwrap(),
        crate::github_transport::Capture {
            repository_id: NonZeroU64::new(51),
            snapshot: failed_snapshot,
            review_failure: None,
            dismissal_failure: None,
        },
    )
    .await
    .unwrap();
    assert_eq!(
        failed_capture.outcome,
        crate::github_approval::Outcome::Failed
    );
    let failed_check_id = failed_capture.check_id;

    let passed_snapshot = serde_json::from_value(json!({
        "authorId": 1,
        "mergedAt": "2026-01-02T12:00:00Z",
        "headSha": head,
        "reviewsComplete": true,
        "dismissalHistoryComplete": true,
        "reviews": [{
            "state": "approved",
            "id": 31,
            "reviewerId": 2,
            "commitSha": head,
            "submittedAt": "2026-01-02T11:00:00Z",
        }],
        "dismissals": [],
    }))
    .unwrap();
    let passed_capture = crate::github_store::store_capture(
        &mut seed_tx,
        Some(&store),
        &workspace,
        &crate::github_transport::Repository {
            owner: "example",
            name: "b75d-61-repo",
        },
        NonZeroU64::new(21).unwrap(),
        crate::github_transport::Capture {
            repository_id: NonZeroU64::new(51),
            snapshot: passed_snapshot,
            review_failure: None,
            dismissal_failure: None,
        },
    )
    .await
    .unwrap();
    assert_eq!(
        passed_capture.outcome,
        crate::github_approval::Outcome::Passed
    );
    let passed_check_id = passed_capture.check_id;

    for (run_id, lower, upper, outcome, check_id) in [
        (
            1_i64,
            "2026-01-01T00:00:00Z",
            "2026-01-02T00:00:00Z",
            "failed",
            failed_check_id.as_str(),
        ),
        (
            2_i64,
            "2026-01-02T00:00:00Z",
            "2026-01-03T00:00:00Z",
            "passed",
            passed_check_id.as_str(),
        ),
    ] {
        sqlx::query(
            "INSERT INTO github_scheduled_check_runs
                 (workspace_id, id, installation_id, repository_id, due_at, window_from,
                  recorded_at, rule_version, outcome, complete)
             VALUES ($1, $2, 2, 51, $4::text::timestamptz, $3::text::timestamptz,
                     $4::text::timestamptz + interval '1 minute', $5,
                     $6::text::check_status, true)",
        )
        .bind(&workspace)
        .bind(run_id)
        .bind(lower)
        .bind(upper)
        .bind(crate::github_approval::RULE_VERSION)
        .bind(outcome)
        .execute(&mut *seed_tx)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO github_scheduled_check_run_checks (workspace_id, run_id, check_id)
             VALUES ($1, $2, $3)",
        )
        .bind(&workspace)
        .bind(run_id)
        .bind(check_id)
        .execute(&mut *seed_tx)
        .await
        .unwrap();
    }
    seed_tx.commit().await.unwrap();

    let failed_digest = fetch_check_revision_digest(&app, &operator, &failed_check_id).await;
    let (st, proposed) = send_json(
        &app,
        Method::POST,
        &format!("/api/checks/{failed_check_id}/exceptions"),
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "b75d-61-propose",
            "ownerMemberId": "operator",
            "evidenceRevisionDigest": failed_digest,
            "reasonCode": "RESIDUAL_RISK_WITHIN_APPETITE",
            "reason": "Time-limited exception pending verified retest.",
            "expiresAt": (Utc::now() + chrono::Duration::days(1)).to_rfc3339(),
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{proposed}");
    let exception_id = proposed["exception"]["id"].as_str().unwrap().to_owned();

    let (st, approved) = send_json(
        &app,
        Method::POST,
        &format!("/api/checks/{failed_check_id}/exceptions/{exception_id}/decision"),
        &approver,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "approver",
            "requestId": "b75d-61-approve",
            "evidenceRevisionDigest": failed_digest,
            "decision": "approved",
            "reason": "Approved for remediation tracking.",
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{approved}");

    let (st, assigned) = send_json(
        &app,
        Method::POST,
        "/api/remediations/github",
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "b75d-61-assign-open",
            "ownerMemberId": "operator",
            "failureRunId": "1",
            "failureCheckId": failed_check_id,
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{assigned}");
    let task_id = assigned["id"].as_str().unwrap().to_owned();
    let task_id_num: i64 = task_id.parse().unwrap();

    // --- Phase 1: `verify` pre-locks `CR.0 checks` before `CR.2 github_remediations` ---
    let mut tx_v = pool.begin().await.unwrap();
    let pid_v: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *tx_v)
        .await
        .unwrap();
    sqlx::query("SELECT id FROM checks WHERE workspace_id = $1 AND id = $2 FOR UPDATE")
        .bind(&workspace)
        .bind(&passed_check_id)
        .fetch_one(&mut *tx_v)
        .await
        .unwrap();

    let verify_app = app.clone();
    let verify_cookie = operator.clone();
    let verify_ws = workspace.clone();
    let verify_task_id = task_id.clone();
    let verify_proof_check = passed_check_id.clone();
    let verify_task = tokio::spawn(async move {
        send_json(
            &verify_app,
            Method::POST,
            &format!("/api/remediations/github/{verify_task_id}/verify"),
            &verify_cookie,
            Some(json!({
                "workspaceId": verify_ws,
                "memberId": "operator",
                "proofRunId": "2",
                "proofCheckId": verify_proof_check,
            })),
        )
        .await
    });

    assert!(
        wait_for_pg_blocker(&pool, pid_v, &verify_task).await,
        "verify must wait on checks(P) before locking github_remediations"
    );
    let locked_task: i32 = sqlx::query_scalar(
        "SELECT 1 FROM github_remediations
         WHERE workspace_id = $1 AND id = $2
         FOR UPDATE NOWAIT",
    )
    .bind(&workspace)
    .bind(task_id_num)
    .fetch_one(&mut *tx_v)
    .await
    .expect("verify must not hold github_remediations lock while waiting on checks");
    assert_eq!(locked_task, 1);
    tx_v.commit().await.unwrap();

    let (verify_st, verify_resp) = verify_task.await.unwrap();
    assert_eq!(verify_st, StatusCode::OK, "{verify_resp}");

    // --- Phase 2: concurrent `assign` vs `retest::link` on verified task `T` (two-gate) ---
    let mut tx_gate_f = pool.begin().await.unwrap();
    let pid_f: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *tx_gate_f)
        .await
        .unwrap();
    sqlx::query("SELECT id FROM checks WHERE workspace_id = $1 AND id = $2 FOR SHARE")
        .bind(&workspace)
        .bind(&failed_check_id)
        .fetch_one(&mut *tx_gate_f)
        .await
        .unwrap();

    let mut tx_gate_t = pool.begin().await.unwrap();
    let pid_t: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *tx_gate_t)
        .await
        .unwrap();
    sqlx::query("SELECT id FROM remediation_tasks WHERE workspace_id = $1 AND id = $2 FOR SHARE")
        .bind(&workspace)
        .bind(task_id_num)
        .fetch_one(&mut *tx_gate_t)
        .await
        .unwrap();

    let assign_app = app.clone();
    let assign_cookie = operator.clone();
    let assign_ws = workspace.clone();
    let assign_failed = failed_check_id.clone();
    let assign_task = tokio::spawn(async move {
        send_json(
            &assign_app,
            Method::POST,
            "/api/remediations/github",
            &assign_cookie,
            Some(json!({
                "workspaceId": assign_ws,
                "memberId": "operator",
                "requestId": "b75d-61-assign-verified",
                "ownerMemberId": "operator",
                "failureRunId": "1",
                "failureCheckId": assign_failed,
            })),
        )
        .await
    });
    assert!(
        wait_for_pg_blocker(&pool, pid_t, &assign_task).await,
        "assign must acquire checks(F) FOR SHARE and wait on remediation_tasks(T) FOR SHARE"
    );

    let retest_task = tokio::spawn(async move {
        send_json(
            &app,
            Method::POST,
            &format!("/api/checks/{failed_check_id}/exceptions/{exception_id}/retest"),
            &operator,
            Some(json!({
                "workspaceId": workspace,
                "memberId": "operator",
                "requestId": "b75d-61-retest-link",
                "evidenceRevisionDigest": failed_digest,
                "remediationId": task_id,
            })),
        )
        .await
    });
    assert!(
        wait_for_pg_blocker(&pool, pid_f, &retest_task).await,
        "retest::link must wait on checks(F) FOR SHARE before locking remediation_tasks(T)"
    );

    tx_gate_t.commit().await.unwrap();
    tx_gate_f.commit().await.unwrap();

    let (assign_res, retest_res) = tokio::join!(assign_task, retest_task);
    let (assign_st, assign_resp) = assign_res.unwrap();
    let (retest_st, retest_resp) = retest_res.unwrap();
    assert_eq!(assign_st, StatusCode::OK, "{assign_resp}");
    assert_eq!(retest_st, StatusCode::CREATED, "{retest_resp}");
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL"]
async fn b75d_356_62_period_preview_reversed_checks_vs_update_rule_no_deadlock() {
    let _job_guard = JOB_RUN_ONCE_GUARD.read().await;
    let pool = test_pool().await;
    let (_dir, _store, app) = build_signed_app(pool.clone());
    let workspace = access::random_token().unwrap();
    let operator = sign_in_as(&pool, &app, &workspace, "operator", Role::Operator, &[]).await;

    // Insert `check_z` before `check_a` inside the preview period 2026-01-01..2026-01-31.
    let check_z = "b75d-62-check-z";
    let check_a = "b75d-62-check-a";
    insert_check_with_observation(
        &pool,
        &workspace,
        check_z,
        "2026-01-10T10:00:00Z",
        "z-observation",
    )
    .await;
    insert_check_with_observation(
        &pool,
        &workspace,
        check_a,
        "2026-01-10T11:00:00Z",
        "a-observation",
    )
    .await;
    let digest_z = fetch_check_revision_digest(&app, &operator, check_z).await;
    let digest_a = fetch_check_revision_digest(&app, &operator, check_a).await;

    // Single gate: hold `checks(check_z) FOR SHARE` (compatible with `period::preview`, conflicts
    // with `rules::update_rule(connector_receipts)` `FOR NO KEY UPDATE`).
    let mut tx_gate_z = pool.begin().await.unwrap();
    let pid_z: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *tx_gate_z)
        .await
        .unwrap();
    sqlx::query("SELECT id FROM checks WHERE workspace_id = $1 AND id = $2 FOR SHARE")
        .bind(&workspace)
        .bind(check_z)
        .fetch_one(&mut *tx_gate_z)
        .await
        .unwrap();

    let rule_app = app.clone();
    let rule_cookie = operator.clone();
    let rule_ws = workspace.clone();
    let rule_task = tokio::spawn(async move {
        send_json(
            &rule_app,
            Method::PUT,
            "/api/retention/rules/connector_receipts",
            &rule_cookie,
            Some(json!({
                "workspaceId": rule_ws,
                "memberId": "operator",
                "retentionDays": 365,
            })),
        )
        .await
    });
    assert!(
        wait_for_pg_blocker(&pool, pid_z, &rule_task).await,
        "rules::update_rule(connector_receipts) must lock check_a then block on check_z"
    );

    let rule_pid: i32 = sqlx::query_scalar(
        "SELECT pid FROM pg_locks
         WHERE NOT granted
           AND $1 = ANY(pg_blocking_pids(pid))
         LIMIT 1",
    )
    .bind(pid_z)
    .fetch_one(&pool)
    .await
    .unwrap();

    let preview_task = tokio::spawn(async move {
        send_json(
            &app,
            Method::POST,
            "/api/audit-engagements/period-preview",
            &operator,
            Some(json!({
                "periodFrom": "2026-01-01",
                "periodUntil": "2026-01-31",
                "records": [
                    { "kind": "check", "checkId": check_z, "evidenceRevisionDigest": digest_z },
                    { "kind": "check", "checkId": check_a, "evidenceRevisionDigest": digest_a },
                ],
            })),
        )
        .await
    });
    assert!(
        wait_for_pg_blocker(&pool, rule_pid, &preview_task).await,
        "period::preview must wait on rule_task holding check_a FOR NO KEY UPDATE"
    );

    tx_gate_z.commit().await.unwrap();

    let (rule_res, preview_res) = tokio::join!(rule_task, preview_task);
    let (rule_st, rule_resp) = rule_res.unwrap();
    let (preview_st, preview_resp) = preview_res.unwrap();
    assert_eq!(rule_st, StatusCode::OK, "{rule_resp}");
    assert_eq!(preview_st, StatusCode::OK, "{preview_resp}");
    let records = preview_resp["records"].as_array().unwrap();
    assert_eq!(records.len(), 2, "{preview_resp}");
    assert_eq!(records[0]["record"]["checkId"], check_z, "{preview_resp}");
    assert_eq!(records[0]["status"], "in_period", "{preview_resp}");
    assert_eq!(records[1]["record"]["checkId"], check_a, "{preview_resp}");
    assert_eq!(records[1]["status"], "in_period", "{preview_resp}");
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL"]
async fn people_joins_and_training_snapshots_retention_legal_holds_and_dsr_erasure() {
    let _job_guard = JOB_RUN_ONCE_GUARD.read().await;
    let pool = test_pool().await;
    let (_dir, _store, app) = build_signed_app(pool.clone());
    let workspace = access::random_token().unwrap();
    let operator = sign_in_as(&pool, &app, &workspace, "operator", Role::Operator, &[]).await;

    let kb4_snapshot = json!({
        "asOf": "2025-12-01T00:00:00Z",
        "complete": true,
        "records": [{
            "workEmail": "alice@northwind.example",
            "recordId": "kb4-enr-1",
            "contentName": "Annual Security 2026",
            "status": "completed",
            "completedOn": "2025-12-01"
        }]
    });

    // 1. Seed expired training_completion_snapshots (PR.10), people_joins_screening_imports (PR.11),
    //    and people_joins_training_imports (PR.12).
    sqlx::query(
        "INSERT INTO training_completion_snapshots (workspace_id, provider, as_of, complete, snapshot)
         VALUES ($1, 'knowbe4', statement_timestamp() - interval '60 days', true, $2)",
    )
    .bind(&workspace)
    .bind(sqlx::types::Json(&kb4_snapshot))
    .execute(&pool)
    .await
    .unwrap();

    let (st, scr_resp) = send_json(
        &app,
        Method::POST,
        "/api/people-joins/screening-imports",
        &operator,
        Some(json!({
            "sourceKind": "screening_csv",
            "sourceName": "Checkr CSV",
            "csv": "work_email,record_id,status,outcome_category,completed_on\nalice@northwind.example,chk-101,completed,clear,2025-12-01\n",
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{scr_resp}");
    let scr_id_1: i64 = scr_resp["import"]["id"].as_str().unwrap().parse().unwrap();
    sqlx::query(
        "UPDATE people_joins_screening_imports
         SET imported_at = statement_timestamp() - interval '60 days'
         WHERE workspace_id = $1 AND id = $2",
    )
    .bind(&workspace)
    .bind(scr_id_1)
    .execute(&pool)
    .await
    .unwrap();

    let (st, trn_resp) = send_json(
        &app,
        Method::POST,
        "/api/people-joins/training-imports",
        &operator,
        Some(json!({
            "sourceKind": "knowbe4_csv",
            "sourceName": "KnowBe4 CSV",
            "csv": "work_email,enrollment_id,campaign_name,status,completed_on\nalice@northwind.example,enr-101,Security Onboarding,Completed,2025-12-01\n",
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{trn_resp}");
    let trn_id_1: i64 = trn_resp["import"]["id"].as_str().unwrap().parse().unwrap();
    sqlx::query(
        "UPDATE people_joins_training_imports
         SET imported_at = statement_timestamp() - interval '60 days'
         WHERE workspace_id = $1 AND id = $2",
    )
    .bind(&workspace)
    .bind(trn_id_1)
    .execute(&pool)
    .await
    .unwrap();

    let snapshot_rec_id = "training_snapshot:knowbe4".to_owned();
    let scr_rec_id_1 = format!("people_joins_screening_import:{scr_id_1}");
    let trn_rec_id_1 = format!("people_joins_training_import:{trn_id_1}");

    // 2. Place a record-specific legal hold on PR.11 and verify status endpoints for all three.
    let (st, hold) = send_json(
        &app,
        Method::POST,
        "/api/retention/legal-holds",
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "pj-hold-scr-1",
            "evidenceClass": "people_records",
            "recordId": scr_rec_id_1,
            "title": "Hold screening import",
            "reason": "Audit preservation",
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{hold}");
    let hold_id = hold["hold"]["id"].as_str().unwrap().to_owned();

    for (rec_id, expect_hold) in [
        (&snapshot_rec_id, false),
        (&scr_rec_id_1, true),
        (&trn_rec_id_1, false),
    ] {
        let (st, status_body) = send_json(
            &app,
            Method::GET,
            &format!("/api/retention/records/people_records/{rec_id}/status"),
            &operator,
            None,
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{rec_id}: {status_body}");
        let has_hold = status_body["blockers"]
            .as_array()
            .unwrap()
            .iter()
            .any(|b| b["kind"] == "legal_hold");
        assert_eq!(has_hold, expect_hold, "{rec_id}: {status_body}");
    }

    // 3. Configure 30-day people_records retention: bulk-sets retention_due_at across PR.10..PR.12.
    let (st, rule) = send_json(
        &app,
        Method::PUT,
        "/api/retention/rules/people_records",
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "retentionDays": 30,
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{rule}");
    assert_eq!(
        rule["updatedRecordCount"], 3,
        "expected PR.10..PR.12 rows updated: {rule}"
    );
    assert_eq!(
        rule["rule"]["recordCount"], 3,
        "expected PR.10..PR.12 rows counted: {rule}"
    );

    let snap_due: Option<DateTime<Utc>> = sqlx::query_scalar(
        "SELECT retention_due_at FROM training_completion_snapshots
         WHERE workspace_id = $1 AND provider = 'knowbe4'",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    let scr_due: Option<DateTime<Utc>> = sqlx::query_scalar(
        "SELECT retention_due_at FROM people_joins_screening_imports
         WHERE workspace_id = $1 AND id = $2",
    )
    .bind(&workspace)
    .bind(scr_id_1)
    .fetch_one(&pool)
    .await
    .unwrap();
    let trn_due: Option<DateTime<Utc>> = sqlx::query_scalar(
        "SELECT retention_due_at FROM people_joins_training_imports
         WHERE workspace_id = $1 AND id = $2",
    )
    .bind(&workspace)
    .bind(trn_id_1)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(snap_due.is_some(), "PR.10 retention_due_at must be set");
    assert!(scr_due.is_some(), "PR.11 retention_due_at must be set");
    assert!(trn_due.is_some(), "PR.12 retention_due_at must be set");

    // 4. Preview separates unheld PR.10 & PR.12 (eligible) from legally held PR.11 (held).
    let (st, preview) = send_json(
        &app,
        Method::GET,
        "/api/retention/preview?evidenceClass=people_records",
        &operator,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{preview}");
    let eligible_ids: BTreeSet<&str> = preview["eligible"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|item| item["recordId"].as_str())
        .collect();
    assert_eq!(
        eligible_ids,
        BTreeSet::from([snapshot_rec_id.as_str(), trn_rec_id_1.as_str()]),
        "{preview}"
    );
    let held_ids: BTreeSet<&str> = preview["held"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|item| item["recordId"].as_str())
        .collect();
    assert_eq!(
        held_ids,
        BTreeSet::from([scr_rec_id_1.as_str()]),
        "{preview}"
    );

    // 5. Retention run tombstones & deletes PR.10 and PR.12 while preserving held PR.11.
    let (st, run_1) = send_json(
        &app,
        Method::POST,
        "/api/retention/run",
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "pj-ret-run-1",
            "evidenceClass": "people_records",
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{run_1}");
    assert_eq!(run_1["deletedCount"], 2, "{run_1}");
    assert_eq!(run_1["heldCount"], 1, "{run_1}");
    let deleted_ids: BTreeSet<&str> = run_1["tombstones"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|t| t["recordId"].as_str())
        .collect();
    assert_eq!(
        deleted_ids,
        BTreeSet::from([snapshot_rec_id.as_str(), trn_rec_id_1.as_str()]),
        "{run_1}"
    );
    for table in [
        "training_completion_snapshots",
        "people_joins_training_imports",
    ] {
        let count: i64 = sqlx::query_scalar(&format!(
            "SELECT count(*) FROM {table} WHERE workspace_id = $1"
        ))
        .bind(&workspace)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(count, 0, "{table} must be emptied by retention run");
    }
    let scr_remaining: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM people_joins_screening_imports WHERE workspace_id = $1",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(scr_remaining, 1, "legally held PR.11 row must remain");

    // 6. Release the hold and confirm a second retention run tombstones & deletes PR.11.
    let (st, released) = send_json(
        &app,
        Method::POST,
        &format!("/api/retention/legal-holds/{hold_id}/release"),
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "pj-hold-scr-1-rel",
            "reason": "Audit closed",
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{released}");

    let (st, run_2) = send_json(
        &app,
        Method::POST,
        "/api/retention/run",
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "pj-ret-run-2",
            "evidenceClass": "people_records",
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{run_2}");
    assert_eq!(run_2["deletedCount"], 1, "{run_2}");
    assert_eq!(run_2["tombstones"][0]["recordId"], scr_rec_id_1, "{run_2}");

    // 7. Fresh inserts under the active 30-day rule must get retention_due_at populated by the
    //    BEFORE INSERT trigger, and DSR erasure must erase all 3 (PR.10..PR.12) with tombstones.
    sqlx::query(
        "INSERT INTO training_completion_snapshots (workspace_id, provider, as_of, complete, snapshot)
         VALUES ($1, 'knowbe4', statement_timestamp(), true, $2)",
    )
    .bind(&workspace)
    .bind(sqlx::types::Json(&kb4_snapshot))
    .execute(&pool)
    .await
    .unwrap();

    let (st, scr_2_resp) = send_json(
        &app,
        Method::POST,
        "/api/people-joins/screening-imports",
        &operator,
        Some(json!({
            "sourceKind": "screening_csv",
            "sourceName": "Checkr CSV",
            "csv": "work_email,record_id,status,outcome_category,completed_on\nalice@northwind.example,chk-202,completed,clear,2026-03-01\n",
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{scr_2_resp}");
    let scr_id_2: i64 = scr_2_resp["import"]["id"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();

    let (st, trn_2_resp) = send_json(
        &app,
        Method::POST,
        "/api/people-joins/training-imports",
        &operator,
        Some(json!({
            "sourceKind": "knowbe4_csv",
            "sourceName": "KnowBe4 CSV",
            "csv": "work_email,enrollment_id,campaign_name,status,completed_on\nalice@northwind.example,enr-202,Security Onboarding,Completed,2026-03-01\n",
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{trn_2_resp}");
    let trn_id_2: i64 = trn_2_resp["import"]["id"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();

    let snap_due_2: Option<DateTime<Utc>> = sqlx::query_scalar(
        "SELECT retention_due_at FROM training_completion_snapshots
         WHERE workspace_id = $1 AND provider = 'knowbe4'",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    let scr_due_2: Option<DateTime<Utc>> = sqlx::query_scalar(
        "SELECT retention_due_at FROM people_joins_screening_imports
         WHERE workspace_id = $1 AND id = $2",
    )
    .bind(&workspace)
    .bind(scr_id_2)
    .fetch_one(&pool)
    .await
    .unwrap();
    let trn_due_2: Option<DateTime<Utc>> = sqlx::query_scalar(
        "SELECT retention_due_at FROM people_joins_training_imports
         WHERE workspace_id = $1 AND id = $2",
    )
    .bind(&workspace)
    .bind(trn_id_2)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(
        snap_due_2.is_some() && scr_due_2.is_some() && trn_due_2.is_some(),
        "BEFORE INSERT triggers must populate retention_due_at for PR.10..PR.12"
    );

    let (st, before_dsr) = send_json(&app, Method::GET, "/api/people-joins", &operator, None).await;
    assert_eq!(st, StatusCode::OK, "{before_dsr}");
    assert_eq!(before_dsr["health"], "configured", "{before_dsr}");

    let (st, dsr) = send_json(
        &app,
        Method::POST,
        "/api/data-subject-requests",
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "pj-dsr-1",
            "receivedOn": "2026-03-10",
            "intakeChannel": "email",
            "processingRole": "controller",
            "requesterType": "employee",
            "requestTypes": ["erasure"],
            "summary": "Erase training snapshot and people-joins imports",
            "ownerMemberId": "operator",
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{dsr}");
    let dsr_id = dsr["request"]["id"].as_str().unwrap().to_owned();

    let scr_rec_id_2 = format!("people_joins_screening_import:{scr_id_2}");
    let trn_rec_id_2 = format!("people_joins_training_import:{trn_id_2}");

    // Verify a legal hold on PR.10 blocks DSR erasure with 409 until released.
    let (st, snap_hold) = send_json(
        &app,
        Method::POST,
        "/api/retention/legal-holds",
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "pj-hold-snap-dsr",
            "evidenceClass": "people_records",
            "recordId": snapshot_rec_id,
            "title": "Hold KnowBe4 training snapshot",
            "reason": "Pending legal review",
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{snap_hold}");
    let snap_hold_id = snap_hold["hold"]["id"].as_str().unwrap().to_owned();

    let (st, blocked) = send_json(
        &app,
        Method::POST,
        &format!("/api/data-subject-requests/{dsr_id}/erasure/execute"),
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "pj-dsr-exec-blocked",
            "targets": [
                { "evidenceClass": "people_records", "recordId": trn_rec_id_2 },
                { "evidenceClass": "people_records", "recordId": scr_rec_id_2 },
                { "evidenceClass": "people_records", "recordId": snapshot_rec_id },
            ],
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CONFLICT, "{blocked}");
    assert_eq!(
        blocked["error"], "retention_legal_basis_required",
        "{blocked}"
    );

    let (st, snap_released) = send_json(
        &app,
        Method::POST,
        &format!("/api/retention/legal-holds/{snap_hold_id}/release"),
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "pj-hold-snap-dsr-rel",
            "reason": "Legal review complete",
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{snap_released}");

    // Submit targets in reverse canonical order (PR.12, PR.11, PR.10) to exercise CanonicalLockKey sorting.
    let (st, erased) = send_json(
        &app,
        Method::POST,
        &format!("/api/data-subject-requests/{dsr_id}/erasure/execute"),
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "pj-dsr-exec-1",
            "targets": [
                { "evidenceClass": "people_records", "recordId": trn_rec_id_2 },
                { "evidenceClass": "people_records", "recordId": scr_rec_id_2 },
                { "evidenceClass": "people_records", "recordId": snapshot_rec_id },
            ],
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{erased}");
    let dsr_tombstones = erased["tombstones"].as_array().unwrap();
    assert_eq!(dsr_tombstones.len(), 3, "{erased}");
    let dsr_record_ids: Vec<&str> = dsr_tombstones
        .iter()
        .filter_map(|t| t["recordId"].as_str())
        .collect();
    assert_eq!(
        dsr_record_ids,
        vec![
            snapshot_rec_id.as_str(),
            scr_rec_id_2.as_str(),
            trn_rec_id_2.as_str(),
        ],
        "DSR erasure must lock and tombstone PR.10 -> PR.11 -> PR.12 in canonical order: {erased}"
    );
    for tombstone in dsr_tombstones {
        assert_eq!(tombstone["deletionTrigger"], "dsr_erasure", "{tombstone}");
        assert_eq!(tombstone["dsrRequestId"], dsr_id, "{tombstone}");
        assert!(
            tombstone["originalDigest"]
                .as_str()
                .is_some_and(|d| d.starts_with("sha256:")),
            "{tombstone}"
        );
    }

    for table in [
        "training_completion_snapshots",
        "people_joins_screening_imports",
        "people_joins_training_imports",
    ] {
        let count: i64 = sqlx::query_scalar(&format!(
            "SELECT count(*) FROM {table} WHERE workspace_id = $1"
        ))
        .bind(&workspace)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(count, 0, "{table} must be emptied after DSR erasure");
    }

    let (st, after_dsr) = send_json(&app, Method::GET, "/api/people-joins", &operator, None).await;
    assert_eq!(st, StatusCode::OK, "{after_dsr}");
    assert_eq!(after_dsr["health"], "not_configured", "{after_dsr}");
    assert!(after_dsr["latestScreeningImport"].is_null(), "{after_dsr}");
    assert!(after_dsr["latestTrainingImport"].is_null(), "{after_dsr}");
    assert!(
        after_dsr["apiTrainingSnapshots"]
            .as_array()
            .unwrap()
            .is_empty(),
        "{after_dsr}"
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL"]
async fn people_joins_import_pruning_respects_legal_holds_and_latest_id_order() {
    let _job_guard = JOB_RUN_ONCE_GUARD.read().await;
    let pool = test_pool().await;
    let (_dir, _store, app) = build_signed_app(pool.clone());
    let workspace = access::random_token().unwrap();
    let operator = sign_in_as(&pool, &app, &workspace, "operator", Role::Operator, &[]).await;

    let upload_screening = |csv: &str| {
        let app = app.clone();
        let operator = operator.clone();
        let csv = csv.to_owned();
        async move {
            let (st, body) = send_json(
                &app,
                Method::POST,
                "/api/people-joins/screening-imports",
                &operator,
                Some(json!({
                    "sourceKind": "screening_csv",
                    "sourceName": "Checkr CSV",
                    "csv": csv,
                })),
            )
            .await;
            assert_eq!(st, StatusCode::CREATED, "{body}");
            body["import"]["id"]
                .as_str()
                .unwrap()
                .parse::<i64>()
                .unwrap()
        }
    };

    // 1. Uploading a 2nd screening import prunes the unheld 1st import.
    let scr_1 = upload_screening(
        "work_email,record_id,status,outcome_category,completed_on\nalice@northwind.example,chk-1,completed,clear,2026-03-01\n",
    )
    .await;
    let scr_2 = upload_screening(
        "work_email,record_id,status,outcome_category,completed_on\nalice@northwind.example,chk-2,completed,clear,2026-03-02\n",
    )
    .await;
    assert!(scr_2 > scr_1);
    let scr_ids: Vec<i64> = sqlx::query_scalar(
        "SELECT id FROM people_joins_screening_imports WHERE workspace_id = $1 ORDER BY id ASC",
    )
    .bind(&workspace)
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(
        scr_ids,
        vec![scr_2],
        "unheld superseded screening import must be pruned"
    );

    // 2. Placing a record-specific legal hold on scr_2 preserves scr_2 across subsequent uploads.
    let (st, rec_hold) = send_json(
        &app,
        Method::POST,
        "/api/retention/legal-holds",
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "prune-hold-scr-2",
            "evidenceClass": "people_records",
            "recordId": format!("people_joins_screening_import:{scr_2}"),
            "title": "Preserve screening import #2",
            "reason": "Litigation hold",
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{rec_hold}");
    let rec_hold_id = rec_hold["hold"]["id"].as_str().unwrap().to_owned();

    let scr_3 = upload_screening(
        "work_email,record_id,status,outcome_category,completed_on\nalice@northwind.example,chk-3,completed,clear,2026-03-03\n",
    )
    .await;
    let scr_ids: Vec<i64> = sqlx::query_scalar(
        "SELECT id FROM people_joins_screening_imports WHERE workspace_id = $1 ORDER BY id ASC",
    )
    .bind(&workspace)
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(
        scr_ids,
        vec![scr_2, scr_3],
        "legally held superseded screening import must not be pruned"
    );

    // 3. Even if scr_3 has an earlier imported_at timestamp (backwards clock step), ORDER BY id DESC
    //    LIMIT 1 still selects scr_3 as the latest import (412-35).
    sqlx::query(
        "UPDATE people_joins_screening_imports
         SET imported_at = imported_at - interval '1 hour'
         WHERE workspace_id = $1 AND id = $2",
    )
    .bind(&workspace)
    .bind(scr_3)
    .execute(&pool)
    .await
    .unwrap();
    let (st, status) = send_json(&app, Method::GET, "/api/people-joins", &operator, None).await;
    assert_eq!(st, StatusCode::OK, "{status}");
    assert_eq!(
        status["latestScreeningImport"]["id"],
        scr_3.to_string(),
        "latest screening import must follow ORDER BY id DESC LIMIT 1: {status}"
    );

    // 4. Uploading scr_4 prunes unheld scr_3 while continuing to preserve held scr_2.
    let scr_4 = upload_screening(
        "work_email,record_id,status,outcome_category,completed_on\nalice@northwind.example,chk-4,completed,clear,2026-03-04\n",
    )
    .await;
    let scr_ids: Vec<i64> = sqlx::query_scalar(
        "SELECT id FROM people_joins_screening_imports WHERE workspace_id = $1 ORDER BY id ASC",
    )
    .bind(&workspace)
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(
        scr_ids,
        vec![scr_2, scr_4],
        "unheld scr_3 must be pruned while held scr_2 remains"
    );

    // 5. Release record hold and place a class-wide people_records legal hold: all existing rows
    //    must survive a new upload, and once released a subsequent upload prunes them all.
    let (st, _) = send_json(
        &app,
        Method::POST,
        &format!("/api/retention/legal-holds/{rec_hold_id}/release"),
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "prune-hold-scr-2-rel",
            "reason": "Replaced by class hold",
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    let (st, class_hold) = send_json(
        &app,
        Method::POST,
        "/api/retention/legal-holds",
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "prune-class-hold",
            "evidenceClass": "people_records",
            "title": "Class-wide people records hold",
            "reason": "Preserve all people records",
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{class_hold}");
    let class_hold_id = class_hold["hold"]["id"].as_str().unwrap().to_owned();

    let scr_5 = upload_screening(
        "work_email,record_id,status,outcome_category,completed_on\nalice@northwind.example,chk-5,completed,clear,2026-03-05\n",
    )
    .await;
    let scr_ids: Vec<i64> = sqlx::query_scalar(
        "SELECT id FROM people_joins_screening_imports WHERE workspace_id = $1 ORDER BY id ASC",
    )
    .bind(&workspace)
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(
        scr_ids,
        vec![scr_2, scr_4, scr_5],
        "class-wide people_records hold must prevent pruning all superseded screening imports"
    );

    let (st, _) = send_json(
        &app,
        Method::POST,
        &format!("/api/retention/legal-holds/{class_hold_id}/release"),
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "prune-class-hold-rel",
            "reason": "Hold lifted",
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    let scr_6 = upload_screening(
        "work_email,record_id,status,outcome_category,completed_on\nalice@northwind.example,chk-6,completed,clear,2026-03-06\n",
    )
    .await;
    let scr_ids: Vec<i64> = sqlx::query_scalar(
        "SELECT id FROM people_joins_screening_imports WHERE workspace_id = $1 ORDER BY id ASC",
    )
    .bind(&workspace)
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(
        scr_ids,
        vec![scr_6],
        "all unheld superseded screening imports must be pruned once holds are released"
    );

    // 6. Repeat pruning + legal-hold preservation + ORDER BY id DESC verification for training imports.
    let upload_training = |csv: &str| {
        let app = app.clone();
        let operator = operator.clone();
        let csv = csv.to_owned();
        async move {
            let (st, body) = send_json(
                &app,
                Method::POST,
                "/api/people-joins/training-imports",
                &operator,
                Some(json!({
                    "sourceKind": "knowbe4_csv",
                    "sourceName": "KnowBe4 CSV",
                    "csv": csv,
                })),
            )
            .await;
            assert_eq!(st, StatusCode::CREATED, "{body}");
            body["import"]["id"]
                .as_str()
                .unwrap()
                .parse::<i64>()
                .unwrap()
        }
    };

    let trn_1 = upload_training(
        "work_email,enrollment_id,campaign_name,status,completed_on\nalice@northwind.example,enr-1,Security Onboarding,Completed,2026-03-01\n",
    )
    .await;
    let trn_2 = upload_training(
        "work_email,enrollment_id,campaign_name,status,completed_on\nalice@northwind.example,enr-2,Security Onboarding,Completed,2026-03-02\n",
    )
    .await;
    assert!(trn_2 > trn_1);
    let trn_ids: Vec<i64> = sqlx::query_scalar(
        "SELECT id FROM people_joins_training_imports WHERE workspace_id = $1 ORDER BY id ASC",
    )
    .bind(&workspace)
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(
        trn_ids,
        vec![trn_2],
        "unheld superseded training import must be pruned"
    );

    let (st, trn_hold) = send_json(
        &app,
        Method::POST,
        "/api/retention/legal-holds",
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "prune-hold-trn-2",
            "evidenceClass": "people_records",
            "recordId": format!("people_joins_training_import:{trn_2}"),
            "title": "Preserve training import #2",
            "reason": "Regulatory review",
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{trn_hold}");

    let trn_3 = upload_training(
        "work_email,enrollment_id,campaign_name,status,completed_on\nalice@northwind.example,enr-3,Security Onboarding,Completed,2026-03-03\n",
    )
    .await;
    let trn_ids: Vec<i64> = sqlx::query_scalar(
        "SELECT id FROM people_joins_training_imports WHERE workspace_id = $1 ORDER BY id ASC",
    )
    .bind(&workspace)
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(
        trn_ids,
        vec![trn_2, trn_3],
        "legally held superseded training import must not be pruned"
    );

    sqlx::query(
        "UPDATE people_joins_training_imports
         SET imported_at = imported_at - interval '1 hour'
         WHERE workspace_id = $1 AND id = $2",
    )
    .bind(&workspace)
    .bind(trn_3)
    .execute(&pool)
    .await
    .unwrap();
    let (st, status) = send_json(&app, Method::GET, "/api/people-joins", &operator, None).await;
    assert_eq!(st, StatusCode::OK, "{status}");
    assert_eq!(
        status["latestTrainingImport"]["id"],
        trn_3.to_string(),
        "latest training import must follow ORDER BY id DESC LIMIT 1: {status}"
    );
}
