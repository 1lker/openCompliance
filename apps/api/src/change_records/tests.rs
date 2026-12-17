use std::path::Path;

use axum::{
    Router,
    body::{Body, to_bytes},
    http::{HeaderMap, Method, Request, StatusCode, header},
};
use chrono::{Duration, Utc};
use serde_json::{Value, json};
use sqlx::PgPool;
use tower::ServiceExt;

use crate::{
    AppState,
    access::{self, AccessPolicy, Role},
    capabilities::{Preset, UNCHANGED_INTERNAL_MEMBER},
};

mod sort;

const ORIGIN: &str = "http://127.0.0.1:3000";
const CHANGES: &str = "/api/changes";
const V1_CHANGES: &str = "/api/v1/changes";
const ACTIVITY: &str = "/api/workspace/activity";

async fn database() -> PgPool {
    crate::test_support::connect_and_migrate_env("OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL")
        .await
}

fn app(pool: &PgPool) -> Router {
    let state = AppState {
        pool: pool.clone(),
        evidence_store: None,
        access: AccessPolicy::new(ORIGIN, false, false).unwrap(),
        oidc: None,
        github: None,
    };
    crate::app(state, Path::new("unused"))
}

struct Answer {
    status: StatusCode,
    headers: HeaderMap,
    body: Value,
    text: String,
}

impl Answer {
    fn error(&self) -> &str {
        self.body["error"].as_str().unwrap_or_default()
    }
}

#[derive(Clone, Copy)]
enum Auth<'a> {
    None,
    Session(&'a str),
    Token(&'a str, Option<&'a str>),
}

async fn send(
    app: &Router,
    method: Method,
    path: &str,
    auth: Auth<'_>,
    body: Option<Value>,
) -> Answer {
    let mut req = Request::builder().method(method).uri(path);
    match auth {
        Auth::None => {
            req = req.header(header::ORIGIN, ORIGIN);
        }
        Auth::Session(cookie) => {
            req = req
                .header(header::ORIGIN, ORIGIN)
                .header(header::COOKIE, cookie);
        }
        Auth::Token(token, idempotency_key) => {
            req = req.header(header::AUTHORIZATION, format!("Bearer {token}"));
            if let Some(key) = idempotency_key {
                req = req.header("idempotency-key", key);
            }
        }
    }
    let body = match body {
        Some(value) => {
            req = req.header(header::CONTENT_TYPE, "application/json");
            Body::from(value.to_string())
        }
        None => Body::empty(),
    };
    let response = app.clone().oneshot(req.body(body).unwrap()).await.unwrap();
    let status = response.status();
    let headers = response.headers().clone();
    let bytes = to_bytes(response.into_body(), 4 * 1024 * 1024)
        .await
        .unwrap();
    let text = String::from_utf8(bytes.to_vec()).unwrap();
    Answer {
        status,
        headers,
        body: serde_json::from_str(&text).unwrap_or(Value::Null),
        text,
    }
}

async fn sign_in_member(
    pool: &PgPool,
    app: &Router,
    workspace: &str,
    member: &str,
    display_name: &str,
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
    sqlx::query(
        "INSERT INTO workspace_member_profiles (workspace_id, member_id, display_name)
         VALUES ($1, $2, $3)
         ON CONFLICT (workspace_id, member_id) DO UPDATE SET display_name = EXCLUDED.display_name",
    )
    .bind(workspace)
    .bind(member)
    .bind(display_name)
    .execute(pool)
    .await
    .unwrap();
    let answer = send(
        app,
        Method::POST,
        "/api/session",
        Auth::None,
        Some(json!({ "code": code })),
    )
    .await;
    assert_eq!(answer.status, StatusCode::NO_CONTENT, "{}", answer.text);
    answer.headers[header::SET_COOKIE]
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_owned()
}

async fn seed_scope_entry(
    app: &Router,
    cookie: &str,
    workspace: &str,
    member: &str,
    request_id: &str,
    name: &str,
) -> String {
    let answer = send(
        app,
        Method::POST,
        "/api/program/scope",
        Auth::Session(cookie),
        Some(json!({
            "workspaceId": workspace,
            "memberId": member,
            "requestId": request_id,
            "kind": "system",
            "name": name,
            "description": "Production system in scope",
        })),
    )
    .await;
    assert_eq!(answer.status, StatusCode::CREATED, "{}", answer.text);
    answer.body["entry"]["id"].as_str().unwrap().to_owned()
}

#[allow(clippy::too_many_arguments)]
async fn seed_evidence_document_with_classification(
    pool: &PgPool,
    workspace: &str,
    member: &str,
    request_id: &str,
    title: &str,
    file_name: &str,
    classification: &str,
    digest_char: char,
) -> String {
    let doc_id: i64 = sqlx::query_scalar(
        "INSERT INTO evidence_documents
             (workspace_id, title, classification, owner_member_id, created_by_member_id, request_id)
         VALUES ($1, $2, $3::evidence_document_classification, $4, $4, $5)
         RETURNING id",
    )
    .bind(workspace)
    .bind(title)
    .bind(classification)
    .bind(member)
    .bind(request_id)
    .fetch_one(pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO evidence_document_versions
             (workspace_id, document_id, version, content_digest, size_bytes, content_type,
              file_name, uploaded_by_member_id, request_id)
         VALUES ($1, $2, 1, $3, 128, 'application/pdf', $4, $5, $6)",
    )
    .bind(workspace)
    .bind(doc_id)
    .bind(digest_char.to_string().repeat(64))
    .bind(file_name)
    .bind(member)
    .bind(format!("{request_id}-v1"))
    .execute(pool)
    .await
    .unwrap();
    doc_id.to_string()
}

async fn seed_evidence_document(
    pool: &PgPool,
    workspace: &str,
    member: &str,
    request_id: &str,
    title: &str,
    file_name: &str,
) -> String {
    seed_evidence_document_with_classification(
        pool, workspace, member, request_id, title, file_name, "internal", 'a',
    )
    .await
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn normal_change_full_lifecycle_with_independent_approval_linked_evidence_and_closure() {
    let pool = database().await;
    let app = app(&pool);
    let workspace = access::random_token().unwrap();
    let other_workspace = access::random_token().unwrap();

    let alice = sign_in_member(
        &pool,
        &app,
        &workspace,
        "alice",
        "Alice Operator",
        Role::Operator,
        &UNCHANGED_INTERNAL_MEMBER,
    )
    .await;
    let bob = sign_in_member(
        &pool,
        &app,
        &workspace,
        "bob",
        "Bob Approver",
        Role::Operator,
        &UNCHANGED_INTERNAL_MEMBER,
    )
    .await;
    let _other_op = sign_in_member(
        &pool,
        &app,
        &other_workspace,
        "carol",
        "Carol Other",
        Role::Operator,
        &UNCHANGED_INTERNAL_MEMBER,
    )
    .await;

    let system_id = seed_scope_entry(&app, &alice, &workspace, "alice", "sys-1", "Prod IAM").await;
    let doc_id = seed_evidence_document(
        &pool,
        &workspace,
        "alice",
        "doc-1",
        "IAM diff screenshot",
        "iam-diff.pdf",
    )
    .await;
    let foreign_doc_id = seed_evidence_document(
        &pool,
        &other_workspace,
        "carol",
        "doc-foreign",
        "Foreign doc",
        "foreign.pdf",
    )
    .await;

    let create_payload = json!({
        "requestId": "chg-create-1",
        "title": "Tighten production IAM assume-role trust policy",
        "description": "Restrict AssumeRole principal to prod CI OIDC role.",
        "systemScopeEntryId": system_id,
        "category": "cloud-console-and-iam",
        "changeType": "normal",
        "plannedAt": "2026-12-06T12:00:00Z",
        "riskImpactNote": "Low risk; scoped to single deployment role.",
        "testingNote": "Validated in staging AWS account.",
        "rollbackPlan": "Restore previous IAM trust policy JSON snapshot.",
        "linkedTicketRef": "INFRA-402",
        "checklist": [true, true, true, false, false, false],
    });

    let created = send(
        &app,
        Method::POST,
        CHANGES,
        Auth::Session(&alice),
        Some(create_payload.clone()),
    )
    .await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.text);
    let change_id = created.body["change"]["id"].as_str().unwrap().to_owned();
    assert_eq!(created.body["change"]["state"], "draft");
    assert_eq!(created.body["change"]["changeType"], "normal");
    assert_eq!(created.body["change"]["systemName"], "Prod IAM");
    assert_eq!(
        created.body["change"]["requester"]["displayName"],
        "Alice Operator"
    );
    assert_eq!(created.body["change"]["source"], "manual");
    assert_eq!(
        created.body["change"]["emergencyApprovalStatus"],
        "not_applicable"
    );

    // Idempotent replay returns 200 with same ID; reused requestId with different body -> 409.
    let replayed = send(
        &app,
        Method::POST,
        CHANGES,
        Auth::Session(&alice),
        Some(create_payload),
    )
    .await;
    assert_eq!(replayed.status, StatusCode::OK, "{}", replayed.text);
    assert_eq!(replayed.body["change"]["id"], change_id);

    let reused = send(
        &app,
        Method::POST,
        CHANGES,
        Auth::Session(&alice),
        Some(json!({
            "requestId": "chg-create-1",
            "title": "Different title",
            "category": "cloud-console-and-iam",
            "changeType": "normal",
        })),
    )
    .await;
    assert_eq!(reused.status, StatusCode::CONFLICT);
    assert_eq!(reused.error(), "request_id_reused");

    // Submit for approval.
    let submitted = send(
        &app,
        Method::POST,
        &format!("{CHANGES}/{change_id}/submit"),
        Auth::Session(&alice),
        Some(json!({ "requestId": "sub-1" })),
    )
    .await;
    assert_eq!(submitted.status, StatusCode::OK, "{}", submitted.text);
    assert_eq!(submitted.body["change"]["state"], "awaiting_approval");

    // Acceptance 2: requester CANNOT approve their own change.
    let self_approve = send(
        &app,
        Method::POST,
        &format!("{CHANGES}/{change_id}/approve"),
        Auth::Session(&alice),
        Some(json!({ "requestId": "app-self-1", "note": "Looks good to me" })),
    )
    .await;
    assert_eq!(
        self_approve.status,
        StatusCode::FORBIDDEN,
        "{}",
        self_approve.text
    );
    assert_eq!(self_approve.error(), "self_approval_not_allowed");

    // Independent approver (Bob) approves.
    let approved = send(
        &app,
        Method::POST,
        &format!("{CHANGES}/{change_id}/approve"),
        Auth::Session(&bob),
        Some(json!({ "requestId": "app-bob-1", "note": "Verified trust policy diff" })),
    )
    .await;
    assert_eq!(approved.status, StatusCode::OK, "{}", approved.text);
    assert_eq!(approved.body["change"]["state"], "approved");
    assert_eq!(
        approved.body["change"]["approvedBy"]["displayName"],
        "Bob Approver"
    );
    assert!(approved.body["change"]["approvedAt"].is_string());

    // Foreign workspace evidence document is refused with 422.
    let bad_doc = send(
        &app,
        Method::POST,
        &format!("{CHANGES}/{change_id}/implement"),
        Auth::Session(&alice),
        Some(json!({
            "requestId": "impl-bad-doc",
            "actualAt": "2026-12-06T12:15:00Z",
            "outcome": "successful",
            "evidenceDocumentIds": [foreign_doc_id],
        })),
    )
    .await;
    assert_eq!(bad_doc.status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(bad_doc.error(), "unknown_evidence_document");

    // Implement with valid linked evidence document.
    let implemented = send(
        &app,
        Method::POST,
        &format!("{CHANGES}/{change_id}/implement"),
        Auth::Session(&alice),
        Some(json!({
            "requestId": "impl-1",
            "actualAt": "2026-12-06T12:15:00Z",
            "outcome": "successful",
            "notes": "Applied in AWS IAM console and verified CloudTrail event.",
            "evidenceDocumentIds": [doc_id],
        })),
    )
    .await;
    assert_eq!(implemented.status, StatusCode::OK, "{}", implemented.text);
    assert_eq!(implemented.body["change"]["state"], "implemented");
    assert_eq!(
        implemented.body["change"]["implementedWithoutApproval"],
        false
    );
    assert_eq!(implemented.body["change"]["outcome"], "successful");
    assert_eq!(implemented.body["change"]["evidenceDocumentCount"], 1);
    assert_eq!(
        implemented.body["evidenceDocuments"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    assert_eq!(
        implemented.body["evidenceDocuments"][0]["title"],
        "IAM diff screenshot"
    );

    // Close change.
    let closed = send(
        &app,
        Method::POST,
        &format!("{CHANGES}/{change_id}/close"),
        Auth::Session(&alice),
        Some(json!({ "requestId": "close-1", "note": "Reconciled to Terraform" })),
    )
    .await;
    assert_eq!(closed.status, StatusCode::OK, "{}", closed.text);
    assert_eq!(closed.body["change"]["state"], "closed");
    assert_eq!(
        closed.body["change"]["closedBy"]["displayName"],
        "Alice Operator"
    );

    // Detail returns full history and linked evidence documents.
    let detail = send(
        &app,
        Method::GET,
        &format!("{CHANGES}/{change_id}"),
        Auth::Session(&alice),
        None,
    )
    .await;
    assert_eq!(detail.status, StatusCode::OK, "{}", detail.text);
    let actions: Vec<&str> = detail.body["history"]
        .as_array()
        .unwrap()
        .iter()
        .map(|item| item["action"].as_str().unwrap())
        .collect();
    assert_eq!(
        actions,
        ["closed", "implemented", "approved", "submitted", "created"]
    );

    // Activity log recorded lifecycle events cleanly.
    let activity = send(&app, Method::GET, ACTIVITY, Auth::Session(&alice), None).await;
    assert_eq!(activity.status, StatusCode::OK, "{}", activity.text);
    let kinds: Vec<&str> = activity.body["events"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|e| e["kind"].as_str())
        .filter(|k| k.starts_with("change_record_"))
        .collect();
    assert_eq!(
        kinds,
        [
            "change_record_closed",
            "change_record_implemented",
            "change_record_approved",
            "change_record_submitted",
            "change_record_created",
        ]
    );
    // Every lifecycle event points at this change record, so the activity log can name it.
    let records: Vec<&str> = activity.body["events"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|e| {
            e["kind"]
                .as_str()
                .is_some_and(|k| k.starts_with("change_record_"))
        })
        .filter_map(|e| e["changeRecordId"].as_str())
        .collect();
    assert_eq!(records, [change_id.to_string().as_str(); 5]);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn normal_change_implemented_before_approval_lands_in_implemented_without_approval() {
    let pool = database().await;
    let app = app(&pool);
    let workspace = access::random_token().unwrap();
    let alice = sign_in_member(
        &pool,
        &app,
        &workspace,
        "alice",
        "Alice Operator",
        Role::Operator,
        &UNCHANGED_INTERNAL_MEMBER,
    )
    .await;
    let bob = sign_in_member(
        &pool,
        &app,
        &workspace,
        "bob",
        "Bob Approver",
        Role::Operator,
        &UNCHANGED_INTERNAL_MEMBER,
    )
    .await;

    // Case 1: Normal change in awaiting_approval implemented before approval -> implemented_without_approval.
    let created = send(
        &app,
        Method::POST,
        CHANGES,
        Auth::Session(&alice),
        Some(json!({
            "requestId": "unapp-1",
            "title": "Edit production firewall port 443 allowlist",
            "category": "cloud-console-and-iam",
            "changeType": "normal",
            "submit": true,
        })),
    )
    .await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.text);
    assert_eq!(created.body["change"]["state"], "awaiting_approval");
    let id = created.body["change"]["id"].as_str().unwrap().to_owned();

    let impl_res = send(
        &app,
        Method::POST,
        &format!("{CHANGES}/{id}/implement"),
        Auth::Session(&alice),
        Some(json!({
            "requestId": "impl-early-1",
            "actualAt": "2026-12-06T13:00:00Z",
            "outcome": "successful",
            "notes": "Applied before approval completed",
        })),
    )
    .await;
    assert_eq!(impl_res.status, StatusCode::OK, "{}", impl_res.text);
    assert_eq!(
        impl_res.body["change"]["state"],
        "implemented_without_approval"
    );
    assert_eq!(impl_res.body["change"]["implementedWithoutApproval"], true);

    // Normal change cannot be retroactively approved once implemented without approval.
    let retro_approve = send(
        &app,
        Method::POST,
        &format!("{CHANGES}/{id}/approve"),
        Auth::Session(&bob),
        Some(json!({ "requestId": "retro-1" })),
    )
    .await;
    assert_eq!(retro_approve.status, StatusCode::CONFLICT);
    assert_eq!(retro_approve.error(), "invalid_state_transition");

    // Closing preserves the implementedWithoutApproval flag for audit sampling.
    let closed = send(
        &app,
        Method::POST,
        &format!("{CHANGES}/{id}/close"),
        Auth::Session(&alice),
        Some(json!({ "requestId": "close-unapp-1" })),
    )
    .await;
    assert_eq!(closed.status, StatusCode::OK, "{}", closed.text);
    assert_eq!(closed.body["change"]["state"], "closed");
    assert_eq!(closed.body["change"]["implementedWithoutApproval"], true);

    // Case 2: Normal change in draft implemented directly -> also lands in implemented_without_approval.
    let draft = send(
        &app,
        Method::POST,
        CHANGES,
        Auth::Session(&alice),
        Some(json!({
            "requestId": "unapp-draft",
            "title": "Direct DNS TTL tweak",
            "category": "dns-tls-and-email-auth",
            "changeType": "normal",
        })),
    )
    .await;
    let draft_id = draft.body["change"]["id"].as_str().unwrap().to_owned();
    let draft_impl = send(
        &app,
        Method::POST,
        &format!("{CHANGES}/{draft_id}/implement"),
        Auth::Session(&alice),
        Some(json!({
            "requestId": "impl-draft-1",
            "actualAt": "2026-12-06T13:30:00Z",
            "outcome": "rolled_back",
        })),
    )
    .await;
    assert_eq!(draft_impl.status, StatusCode::OK, "{}", draft_impl.text);
    assert_eq!(
        draft_impl.body["change"]["state"],
        "implemented_without_approval"
    );
    assert_eq!(draft_impl.body["change"]["outcome"], "rolled_back");
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn emergency_change_post_hoc_approval_stays_permanently_emergency_with_both_times_and_deadline()
 {
    let pool = database().await;
    let app = app(&pool);
    let workspace = access::random_token().unwrap();
    let alice = sign_in_member(
        &pool,
        &app,
        &workspace,
        "alice",
        "Alice OnCall",
        Role::Operator,
        &UNCHANGED_INTERNAL_MEMBER,
    )
    .await;
    let bob = sign_in_member(
        &pool,
        &app,
        &workspace,
        "bob",
        "Bob Lead",
        Role::Operator,
        &UNCHANGED_INTERNAL_MEMBER,
    )
    .await;

    // Unconfigured workspace has no default emergency review window.
    let unset_settings = send(&app, Method::GET, CHANGES, Auth::Session(&alice), None).await;
    assert_eq!(unset_settings.status, StatusCode::OK);
    assert!(unset_settings.body["settings"]["emergencyApprovalWindowHours"].is_null());
    assert!(unset_settings.body["settings"].get("isDefault").is_none());

    // Non-positive windows rejected; valid window (24h) saved.
    for bad in [0, -5] {
        let res = send(
            &app,
            Method::PUT,
            &format!("{CHANGES}/settings"),
            Auth::Session(&alice),
            Some(json!({ "emergencyApprovalWindowHours": bad })),
        )
        .await;
        assert_eq!(res.status, StatusCode::BAD_REQUEST, "window={bad}");
    }
    let updated_settings = send(
        &app,
        Method::PUT,
        &format!("{CHANGES}/settings"),
        Auth::Session(&alice),
        Some(json!({ "emergencyApprovalWindowHours": 24 })),
    )
    .await;
    assert_eq!(
        updated_settings.status,
        StatusCode::OK,
        "{}",
        updated_settings.text
    );
    assert_eq!(
        updated_settings.body["settings"]["emergencyApprovalWindowHours"],
        24
    );
    assert!(updated_settings.body["settings"].get("isDefault").is_none());

    // Create an emergency change.
    let emg = send(
        &app,
        Method::POST,
        CHANGES,
        Auth::Session(&alice),
        Some(json!({
            "requestId": "emg-1",
            "title": "Block active credential-stuffing ASN at WAF",
            "description": "Emergency mitigation during active incident.",
            "category": "dns-tls-and-email-auth",
            "changeType": "emergency",
            "rollbackPlan": "Remove temporary WAF block rule.",
        })),
    )
    .await;
    assert_eq!(emg.status, StatusCode::CREATED, "{}", emg.text);
    let emg_id = emg.body["change"]["id"].as_str().unwrap().to_owned();

    // Emergency type is PERMANENT: cannot be changed to normal or standard.
    let downgrade = send(
        &app,
        Method::PUT,
        &format!("{CHANGES}/{emg_id}"),
        Auth::Session(&alice),
        Some(json!({
            "title": "Block active credential-stuffing ASN at WAF",
            "description": "Trying to downgrade type",
            "category": "dns-tls-and-email-auth",
            "changeType": "normal",
        })),
    )
    .await;
    assert_eq!(downgrade.status, StatusCode::CONFLICT);
    assert_eq!(downgrade.error(), "emergency_type_permanent");

    // Implement emergency BEFORE approval (1 hour ago -> within 24h window -> pending).
    let one_hour_ago = (Utc::now() - Duration::hours(1)).to_rfc3339();
    let implemented = send(
        &app,
        Method::POST,
        &format!("{CHANGES}/{emg_id}/implement"),
        Auth::Session(&alice),
        Some(json!({
            "requestId": "emg-impl-1",
            "actualAt": one_hour_ago,
            "outcome": "successful",
            "notes": "Mitigated attack traffic immediately.",
        })),
    )
    .await;
    assert_eq!(implemented.status, StatusCode::OK, "{}", implemented.text);
    assert_eq!(implemented.body["change"]["state"], "implemented");
    assert_eq!(implemented.body["change"]["changeType"], "emergency");
    assert_eq!(
        implemented.body["change"]["emergencyApprovalWindowHours"],
        24
    );
    assert_eq!(
        implemented.body["change"]["emergencyApprovalStatus"],
        "pending"
    );
    assert!(implemented.body["change"]["implementedAt"].is_string());
    assert!(implemented.body["change"]["approvedAt"].is_null());

    // Cannot close unapproved emergency change.
    let early_close = send(
        &app,
        Method::POST,
        &format!("{CHANGES}/{emg_id}/close"),
        Auth::Session(&alice),
        Some(json!({ "requestId": "emg-close-early" })),
    )
    .await;
    assert_eq!(early_close.status, StatusCode::CONFLICT);
    assert_eq!(early_close.error(), "emergency_approval_required");

    // Self-approval of emergency change is STILL refused (Acceptance 2).
    let self_app = send(
        &app,
        Method::POST,
        &format!("{CHANGES}/{emg_id}/approve"),
        Auth::Session(&alice),
        Some(json!({ "requestId": "emg-self-app" })),
    )
    .await;
    assert_eq!(self_app.status, StatusCode::FORBIDDEN);
    assert_eq!(self_app.error(), "self_approval_not_allowed");

    // Independent post-hoc approval by Bob (Acceptance 3).
    let post_hoc = send(
        &app,
        Method::POST,
        &format!("{CHANGES}/{emg_id}/approve"),
        Auth::Session(&bob),
        Some(json!({ "requestId": "emg-bob-app", "note": "Reviewed incident log and WAF rule" })),
    )
    .await;
    assert_eq!(post_hoc.status, StatusCode::OK, "{}", post_hoc.text);
    assert_eq!(post_hoc.body["change"]["changeType"], "emergency");
    assert_eq!(post_hoc.body["change"]["state"], "implemented");
    assert!(post_hoc.body["change"]["implementedAt"].is_string());
    assert!(post_hoc.body["change"]["approvedAt"].is_string());
    assert_eq!(
        post_hoc.body["change"]["emergencyApprovalStatus"],
        "approved_on_time"
    );

    // Now closing succeeds.
    let closed = send(
        &app,
        Method::POST,
        &format!("{CHANGES}/{emg_id}/close"),
        Auth::Session(&alice),
        Some(json!({ "requestId": "emg-close-ok" })),
    )
    .await;
    assert_eq!(closed.status, StatusCode::OK, "{}", closed.text);
    assert_eq!(closed.body["change"]["state"], "closed");
    assert_eq!(closed.body["change"]["changeType"], "emergency");

    // Second emergency change implemented 72h ago (past 24h window -> overdue -> approved_late).
    let overdue_emg = send(
        &app,
        Method::POST,
        CHANGES,
        Auth::Session(&alice),
        Some(json!({
            "requestId": "emg-overdue",
            "title": "Emergency break-glass DB connection reset",
            "category": "production-database-manual",
            "changeType": "emergency",
        })),
    )
    .await;
    let overdue_id = overdue_emg.body["change"]["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let three_days_ago = (Utc::now() - Duration::hours(72)).to_rfc3339();
    let overdue_impl = send(
        &app,
        Method::POST,
        &format!("{CHANGES}/{overdue_id}/implement"),
        Auth::Session(&alice),
        Some(json!({
            "requestId": "emg-overdue-impl",
            "actualAt": three_days_ago,
            "outcome": "successful",
        })),
    )
    .await;
    assert_eq!(overdue_impl.status, StatusCode::OK);
    assert_eq!(
        overdue_impl.body["change"]["emergencyApprovalStatus"],
        "overdue"
    );

    let late_approved = send(
        &app,
        Method::POST,
        &format!("{CHANGES}/{overdue_id}/approve"),
        Auth::Session(&bob),
        Some(json!({ "requestId": "emg-late-app", "note": "Late post-hoc review completed" })),
    )
    .await;
    assert_eq!(late_approved.status, StatusCode::OK);
    assert_eq!(
        late_approved.body["change"]["emergencyApprovalStatus"],
        "approved_late"
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn standard_change_pre_approved_and_rejection_flows() {
    let pool = database().await;
    let app = app(&pool);
    let workspace = access::random_token().unwrap();
    let alice = sign_in_member(
        &pool,
        &app,
        &workspace,
        "alice",
        "Alice Operator",
        Role::Operator,
        &UNCHANGED_INTERNAL_MEMBER,
    )
    .await;
    let bob = sign_in_member(
        &pool,
        &app,
        &workspace,
        "bob",
        "Bob Approver",
        Role::Operator,
        &UNCHANGED_INTERNAL_MEMBER,
    )
    .await;

    // Standard change submitted -> directly approved via pre-approved catalog with approvedBy null.
    let std_chg = send(
        &app,
        Method::POST,
        CHANGES,
        Auth::Session(&alice),
        Some(json!({
            "requestId": "std-1",
            "title": "Routine TLS certificate renewal per runbook",
            "category": "dns-tls-and-email-auth",
            "changeType": "standard",
            "submit": true,
        })),
    )
    .await;
    assert_eq!(std_chg.status, StatusCode::CREATED, "{}", std_chg.text);
    assert_eq!(std_chg.body["change"]["state"], "approved");
    assert!(std_chg.body["change"]["approvedBy"].is_null());

    // Normal change rejection requires reason and blocks implementation.
    let norm = send(
        &app,
        Method::POST,
        CHANGES,
        Auth::Session(&alice),
        Some(json!({
            "requestId": "rej-1",
            "title": "Disable MFA for service portal",
            "category": "idp-and-sso-policies",
            "changeType": "normal",
            "submit": true,
        })),
    )
    .await;
    let norm_id = norm.body["change"]["id"].as_str().unwrap().to_owned();

    let no_reason = send(
        &app,
        Method::POST,
        &format!("{CHANGES}/{norm_id}/reject"),
        Auth::Session(&bob),
        Some(json!({ "requestId": "rej-empty", "reason": "   " })),
    )
    .await;
    assert_eq!(no_reason.status, StatusCode::BAD_REQUEST);
    assert_eq!(no_reason.error(), "reason_required");

    let rejected = send(
        &app,
        Method::POST,
        &format!("{CHANGES}/{norm_id}/reject"),
        Auth::Session(&bob),
        Some(json!({ "requestId": "rej-ok", "reason": "Weakens admin MFA policy" })),
    )
    .await;
    assert_eq!(rejected.status, StatusCode::OK, "{}", rejected.text);
    assert_eq!(rejected.body["change"]["state"], "rejected");
    assert_eq!(
        rejected.body["change"]["rejectionReason"],
        "Weakens admin MFA policy"
    );

    let impl_rejected = send(
        &app,
        Method::POST,
        &format!("{CHANGES}/{norm_id}/implement"),
        Auth::Session(&alice),
        Some(json!({
            "requestId": "impl-rej",
            "actualAt": "2026-12-06T14:00:00Z",
            "outcome": "failed",
        })),
    )
    .await;
    assert_eq!(impl_rejected.status, StatusCode::CONFLICT);
    assert_eq!(impl_rejected.error(), "invalid_state_transition");
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn csv_import_preview_validation_and_idempotent_reimport_creates_no_duplicates() {
    let pool = database().await;
    let app = app(&pool);
    let workspace = access::random_token().unwrap();
    let alice = sign_in_member(
        &pool,
        &app,
        &workspace,
        "alice",
        "Alice Operator",
        Role::Operator,
        &UNCHANGED_INTERNAL_MEMBER,
    )
    .await;

    let _sys_id =
        seed_scope_entry(&app, &alice, &workspace, "alice", "sys-fw", "Edge Firewall").await;

    // Preview with one invalid row does NOT write anything.
    let bad_csv = "external_ref,title,category,change_type,system,planned_at\n\
                   CHG-1,Open VPN egress rule,Firewall and Network,normal,Edge Firewall,2026-11-10T09:00:00Z\n\
                   CHG-2,Invalid category row,not-a-real-category,normal,,2026-11-11\n";
    let bad_preview = send(
        &app,
        Method::POST,
        &format!("{CHANGES}/imports/preview"),
        Auth::Session(&alice),
        Some(json!({ "sourceName": "Jira", "csvText": bad_csv })),
    )
    .await;
    assert_eq!(bad_preview.status, StatusCode::OK, "{}", bad_preview.text);
    assert_eq!(bad_preview.body["summary"]["totalRows"], 2);
    assert_eq!(bad_preview.body["summary"]["newCount"], 1);
    assert_eq!(bad_preview.body["summary"]["invalidCount"], 1);
    assert_eq!(bad_preview.body["rows"][0]["status"], "new");
    assert_eq!(
        bad_preview.body["rows"][0]["category"],
        "cloud-console-and-iam"
    );
    assert_eq!(bad_preview.body["rows"][0]["systemName"], "Edge Firewall");
    assert_eq!(bad_preview.body["rows"][1]["status"], "invalid");

    // Attempting to commit CSV with invalid rows is refused atomically.
    let bad_commit = send(
        &app,
        Method::POST,
        &format!("{CHANGES}/imports"),
        Auth::Session(&alice),
        Some(json!({ "requestId": "imp-bad", "sourceName": "Jira", "csvText": bad_csv })),
    )
    .await;
    assert_eq!(bad_commit.status, StatusCode::BAD_REQUEST);
    assert_eq!(bad_commit.error(), "csv_has_invalid_rows");

    // Clean CSV with 2 unique rows + 1 in-batch duplicate (different casing/whitespace on external_ref).
    let good_csv = "external_ref,title,category,change_type,system,actual_at,outcome,rollback_plan\n\
                    CHG-100,Update firewall egress allowlist,Firewall and Network,normal,Edge Firewall,2026-11-15T10:00:00Z,successful,Revert SG rules\n\
                    chg-100,Duplicate of CHG-100,Firewall and Network,normal,Edge Firewall,2026-11-15T10:00:00Z,successful,Revert SG rules\n\
                    CHG-101,Manual vacuum on billing DB,Database and backup,emergency,,2026-11-16T11:00:00Z,successful,Restore snapshot\n";

    let preview1 = send(
        &app,
        Method::POST,
        &format!("{CHANGES}/imports/preview"),
        Auth::Session(&alice),
        Some(json!({ "sourceName": "Jira", "csvText": good_csv })),
    )
    .await;
    assert_eq!(preview1.status, StatusCode::OK, "{}", preview1.text);
    assert_eq!(preview1.body["summary"]["totalRows"], 3);
    assert_eq!(preview1.body["summary"]["newCount"], 2);
    assert_eq!(preview1.body["summary"]["duplicateCount"], 1);
    assert_eq!(preview1.body["summary"]["invalidCount"], 0);

    // Commit creates 2 rows with source = csv_import, sourceName = Jira, importedAt recorded.
    let commit1 = send(
        &app,
        Method::POST,
        &format!("{CHANGES}/imports"),
        Auth::Session(&alice),
        Some(json!({ "requestId": "imp-good-1", "sourceName": "Jira", "csvText": good_csv })),
    )
    .await;
    assert_eq!(commit1.status, StatusCode::CREATED, "{}", commit1.text);
    assert_eq!(commit1.body["createdCount"], 2);
    assert_eq!(commit1.body["duplicateCount"], 1);
    assert_eq!(
        commit1.body["createdChangeIds"].as_array().unwrap().len(),
        2
    );

    // Acceptance 5: Re-previewing flags all 3 rows as duplicates; re-importing with a NEW requestId
    // creates ZERO duplicates!
    let preview2 = send(
        &app,
        Method::POST,
        &format!("{CHANGES}/imports/preview"),
        Auth::Session(&alice),
        Some(json!({ "sourceName": "  jira ", "csvText": good_csv })),
    )
    .await;
    assert_eq!(preview2.status, StatusCode::OK, "{}", preview2.text);
    assert_eq!(preview2.body["summary"]["newCount"], 0);
    assert_eq!(preview2.body["summary"]["duplicateCount"], 3);
    assert!(preview2.body["rows"][0]["existingChangeId"].is_string());

    let commit2 = send(
        &app,
        Method::POST,
        &format!("{CHANGES}/imports"),
        Auth::Session(&alice),
        Some(json!({ "requestId": "imp-good-2", "sourceName": "Jira", "csvText": good_csv })),
    )
    .await;
    assert_eq!(commit2.status, StatusCode::OK, "{}", commit2.text);
    assert_eq!(commit2.body["createdCount"], 0);
    assert_eq!(commit2.body["duplicateCount"], 3);
    assert_eq!(commit2.body["createdChangeIds"], json!([]));

    // Verify exactly 2 records exist in DB and carry csv_import metadata + normal unapproved state.
    let list = send(&app, Method::GET, CHANGES, Auth::Session(&alice), None).await;
    assert_eq!(list.status, StatusCode::OK, "{}", list.text);
    assert_eq!(list.body["total"], 2);
    let rows = list.body["changes"].as_array().unwrap();
    assert!(rows.iter().all(|r| r["source"] == "csv_import"
        && r["sourceName"] == "Jira"
        && r["importedAt"].is_string()));
    let normal_row = rows.iter().find(|r| r["externalRef"] == "CHG-100").unwrap();
    assert_eq!(normal_row["state"], "implemented_without_approval");
    assert_eq!(normal_row["implementedWithoutApproval"], true);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn period_register_filters_search_and_cursor_pagination() {
    let pool = database().await;
    let app = app(&pool);
    let workspace = access::random_token().unwrap();
    let alice = sign_in_member(
        &pool,
        &app,
        &workspace,
        "alice",
        "Alice Operator",
        Role::Operator,
        &UNCHANGED_INTERNAL_MEMBER,
    )
    .await;

    // Seed 35 changes (34 in Jan 2026 + 1 in Dec 2026) to test cursor paging across >30 rows and period filtering.
    for i in 1..=34 {
        let res = send(
            &app,
            Method::POST,
            CHANGES,
            Auth::Session(&alice),
            Some(json!({
                "requestId": format!("pg-{i}"),
                "title": format!("January IAM update {i}"),
                "category": "cloud-console-and-iam",
                "changeType": "standard",
                "plannedAt": "2026-01-15T10:00:00Z",
            })),
        )
        .await;
        assert_eq!(res.status, StatusCode::CREATED, "{}", res.text);
    }
    let dec = send(
        &app,
        Method::POST,
        CHANGES,
        Auth::Session(&alice),
        Some(json!({
            "requestId": "pg-dec",
            "title": "December DNS key rotation",
            "category": "dns-tls-and-email-auth",
            "changeType": "normal",
            "plannedAt": "2026-12-05T15:00:00Z",
        })),
    )
    .await;
    assert_eq!(dec.status, StatusCode::CREATED);

    // Period filter isolates Dec 2026, including first-day, last-day, and single-day boundaries.
    for (query, expected) in [
        ("from=2026-12-01&to=2026-12-31&q=DNS", 1),
        ("from=2026-12-05&to=2026-12-31", 1),
        ("from=2026-12-01&to=2026-12-05", 1),
        ("from=2026-12-05&to=2026-12-05", 1),
        ("from=2026-12-04&to=2026-12-04", 0),
        ("from=2026-12-06&to=2026-12-06", 0),
    ] {
        let page = send(
            &app,
            Method::GET,
            &format!("{CHANGES}?{query}"),
            Auth::Session(&alice),
            None,
        )
        .await;
        assert_eq!(page.status, StatusCode::OK, "{query}: {}", page.text);
        assert_eq!(page.body["total"], expected, "{query}: {}", page.text);
        if expected == 1 {
            assert_eq!(
                page.body["changes"][0]["title"],
                "December DNS key rotation"
            );
        }
    }

    // Reversed period -> 400.
    let bad_period = send(
        &app,
        Method::GET,
        &format!("{CHANGES}?from=2026-12-31&to=2026-12-01"),
        Auth::Session(&alice),
        None,
    )
    .await;
    assert_eq!(bad_period.status, StatusCode::BAD_REQUEST);

    // Cursor pagination walks all 35 records across 2 pages (30 + 5) with no duplicates.
    let page1 = send(&app, Method::GET, CHANGES, Auth::Session(&alice), None).await;
    assert_eq!(page1.status, StatusCode::OK);
    assert_eq!(page1.body["total"], 35);
    assert_eq!(page1.body["changes"].as_array().unwrap().len(), 30);
    let cursor = page1.body["nextAfter"].as_str().unwrap();

    let page2 = send(
        &app,
        Method::GET,
        &format!("{CHANGES}?after={cursor}"),
        Auth::Session(&alice),
        None,
    )
    .await;
    assert_eq!(page2.status, StatusCode::OK);
    assert_eq!(page2.body["total"], 35);
    assert_eq!(page2.body["changes"].as_array().unwrap().len(), 5);
    assert!(page2.body["nextAfter"].is_null());

    // Malformed cursor -> 400.
    let bad_cursor = send(
        &app,
        Method::GET,
        &format!("{CHANGES}?after=not-a-number"),
        Auth::Session(&alice),
        None,
    )
    .await;
    assert_eq!(bad_cursor.status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn participant_can_request_and_submit_but_cannot_approve_implement_import_or_edit_settings() {
    let pool = database().await;
    let app = app(&pool);
    let workspace = access::random_token().unwrap();
    let operator = sign_in_member(
        &pool,
        &app,
        &workspace,
        "op",
        "Operator One",
        Role::Operator,
        &UNCHANGED_INTERNAL_MEMBER,
    )
    .await;
    let participant = sign_in_member(
        &pool,
        &app,
        &workspace,
        "part",
        "Pat Participant",
        Role::Participant,
        &[],
    )
    .await;

    let system_id = seed_scope_entry(
        &app,
        &operator,
        &workspace,
        "op",
        "sys-sso",
        "Corporate IdP",
    )
    .await;

    // Operator creates a separate change (participant must NOT see it).
    let op_chg = send(
        &app,
        Method::POST,
        CHANGES,
        Auth::Session(&operator),
        Some(json!({
            "requestId": "op-only-1",
            "title": "Operator internal change",
            "category": "saas-security-configuration",
            "changeType": "normal",
        })),
    )
    .await;
    let op_chg_id = op_chg.body["change"]["id"].as_str().unwrap().to_owned();

    // Participant can list active systems to select a target system.
    let systems = send(
        &app,
        Method::GET,
        &format!("{CHANGES}/systems"),
        Auth::Session(&participant),
        None,
    )
    .await;
    assert_eq!(systems.status, StatusCode::OK, "{}", systems.text);
    assert_eq!(systems.body["systems"][0]["id"], system_id);

    // Acceptance 6: Participant can create and submit a change request.
    let created = send(
        &app,
        Method::POST,
        CHANGES,
        Auth::Session(&participant),
        Some(json!({
            "requestId": "part-chg-1",
            "title": "Enable Okta phishing-resistant MFA",
            "description": "Require FIDO2 for admin group.",
            "systemScopeEntryId": system_id,
            "category": "idp-and-sso-policies",
            "changeType": "normal",
        })),
    )
    .await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.text);
    let part_id = created.body["change"]["id"].as_str().unwrap().to_owned();
    assert_eq!(
        created.body["change"]["requester"]["displayName"],
        "Pat Participant"
    );
    // Membership `active` status is stripped for non-operators.
    assert!(created.body["change"]["requester"].get("active").is_none());

    let submitted = send(
        &app,
        Method::POST,
        &format!("{CHANGES}/{part_id}/submit"),
        Auth::Session(&participant),
        Some(json!({ "requestId": "part-sub-1" })),
    )
    .await;
    assert_eq!(submitted.status, StatusCode::OK, "{}", submitted.text);
    assert_eq!(submitted.body["change"]["state"], "awaiting_approval");

    // Participant can read workspace settings without seeing member active status.
    let set_win = send(
        &app,
        Method::PUT,
        &format!("{CHANGES}/settings"),
        Auth::Session(&operator),
        Some(json!({ "emergencyApprovalWindowHours": 24 })),
    )
    .await;
    assert_eq!(set_win.status, StatusCode::OK, "{}", set_win.text);
    let part_settings = send(
        &app,
        Method::GET,
        CHANGES,
        Auth::Session(&participant),
        None,
    )
    .await;
    assert_eq!(part_settings.status, StatusCode::OK);
    assert_eq!(
        part_settings.body["settings"]["emergencyApprovalWindowHours"],
        24
    );
    assert!(
        part_settings.body["settings"]["updatedBy"]
            .get("active")
            .is_none()
    );

    // Participant sees only their own change in list; gets byte-identical 404 on operator's change.
    let part_list = send(
        &app,
        Method::GET,
        CHANGES,
        Auth::Session(&participant),
        None,
    )
    .await;
    assert_eq!(part_list.status, StatusCode::OK);
    assert_eq!(part_list.body["total"], 1);
    assert_eq!(part_list.body["changes"][0]["id"], part_id);

    let other_detail = send(
        &app,
        Method::GET,
        &format!("{CHANGES}/{op_chg_id}"),
        Auth::Session(&participant),
        None,
    )
    .await;
    let missing_detail = send(
        &app,
        Method::GET,
        &format!("{CHANGES}/9007199254740991"),
        Auth::Session(&participant),
        None,
    )
    .await;
    assert_eq!(other_detail.status, StatusCode::NOT_FOUND);
    assert_eq!(other_detail.text, missing_detail.text);

    // Acceptance 6: Participant CANNOT approve, reject, implement, close, import, or change settings.
    for (method, path, body) in [
        (
            Method::POST,
            format!("{CHANGES}/{part_id}/approve"),
            json!({ "requestId": "p-app" }),
        ),
        (
            Method::POST,
            format!("{CHANGES}/{part_id}/reject"),
            json!({ "requestId": "p-rej", "reason": "No" }),
        ),
        (
            Method::POST,
            format!("{CHANGES}/{part_id}/implement"),
            json!({ "requestId": "p-impl", "actualAt": "2026-12-06T12:00:00Z", "outcome": "successful" }),
        ),
        (
            Method::POST,
            format!("{CHANGES}/{part_id}/close"),
            json!({ "requestId": "p-close" }),
        ),
        (
            Method::POST,
            format!("{CHANGES}/imports/preview"),
            json!({ "sourceName": "Jira", "csvText": "title,category,change_type\nA,dns-tls-and-email-auth,normal\n" }),
        ),
        (
            Method::PUT,
            format!("{CHANGES}/settings"),
            json!({ "emergencyApprovalWindowHours": 12 }),
        ),
    ] {
        let refused = send(&app, method, &path, Auth::Session(&participant), Some(body)).await;
        assert_eq!(
            (refused.status, refused.error()),
            (StatusCode::FORBIDDEN, "role_not_allowed"),
            "path={path}: {}",
            refused.text
        );
    }

    // Operator can approve the participant's submitted change.
    let approved = send(
        &app,
        Method::POST,
        &format!("{CHANGES}/{part_id}/approve"),
        Auth::Session(&operator),
        Some(json!({ "requestId": "op-app-part" })),
    )
    .await;
    assert_eq!(approved.status, StatusCode::OK, "{}", approved.text);
    assert_eq!(approved.body["change"]["state"], "approved");
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn reviewer_sees_only_sampled_changes_tester_refused_and_cross_workspace_is_byte_identical_404()
 {
    let pool = database().await;
    let app = app(&pool);
    let ws1 = access::random_token().unwrap();
    let ws2 = access::random_token().unwrap();

    let op1 = sign_in_member(
        &pool,
        &app,
        &ws1,
        "op1",
        "Workspace One Operator",
        Role::Operator,
        &UNCHANGED_INTERNAL_MEMBER,
    )
    .await;
    let reviewer = sign_in_member(
        &pool,
        &app,
        &ws1,
        "auditor",
        "External Auditor",
        Role::Reviewer,
        &[],
    )
    .await;
    let tester = sign_in_member(
        &pool,
        &app,
        &ws1,
        "tester",
        "External Tester",
        Role::Tester,
        &[],
    )
    .await;
    let op2 = sign_in_member(
        &pool,
        &app,
        &ws2,
        "op2",
        "Workspace Two Operator",
        Role::Operator,
        &UNCHANGED_INTERNAL_MEMBER,
    )
    .await;

    let c1 = send(
        &app,
        Method::POST,
        CHANGES,
        Auth::Session(&op1),
        Some(json!({
            "requestId": "ws1-c1",
            "title": "Sampled change record",
            "category": "cloud-console-and-iam",
            "changeType": "normal",
        })),
    )
    .await;
    let c1_id = c1.body["change"]["id"].as_str().unwrap().to_owned();
    let c2 = send(
        &app,
        Method::POST,
        CHANGES,
        Auth::Session(&op1),
        Some(json!({
            "requestId": "ws1-c2",
            "title": "Unsampled change record",
            "category": "saas-security-configuration",
            "changeType": "normal",
        })),
    )
    .await;
    let c2_id = c2.body["change"]["id"].as_str().unwrap().to_owned();

    // Unauthenticated -> 401.
    let unauth = send(&app, Method::GET, CHANGES, Auth::None, None).await;
    assert_eq!(unauth.status, StatusCode::UNAUTHORIZED);

    // Tester -> 403 role_not_allowed on list and detail.
    let tester_list = send(&app, Method::GET, CHANGES, Auth::Session(&tester), None).await;
    assert_eq!(tester_list.status, StatusCode::FORBIDDEN);
    assert_eq!(tester_list.error(), "role_not_allowed");

    // Reviewer with NO sampled changes sees empty list and 404 byte-identical to missing ID.
    let rev_empty = send(&app, Method::GET, CHANGES, Auth::Session(&reviewer), None).await;
    assert_eq!(rev_empty.status, StatusCode::OK, "{}", rev_empty.text);
    assert_eq!(rev_empty.body["total"], 0);
    assert_eq!(rev_empty.body["changes"], json!([]));

    let rev_unsampled = send(
        &app,
        Method::GET,
        &format!("{CHANGES}/{c1_id}"),
        Auth::Session(&reviewer),
        None,
    )
    .await;
    let rev_missing = send(
        &app,
        Method::GET,
        &format!("{CHANGES}/9007199254740991"),
        Auth::Session(&reviewer),
        None,
    )
    .await;
    assert_eq!(rev_unsampled.status, StatusCode::NOT_FOUND);
    assert_eq!(rev_unsampled.text, rev_missing.text);

    // Sample ONLY c1 into an open released audit engagement for this reviewer.
    let eng_id = "eng-change-sample";
    sqlx::query(
        "INSERT INTO audit_engagements
             (workspace_id, id, title, period_from, period_until, reviewer_member_id,
              created_by_member_id, request_id, request_digest,
              released_at, released_by_member_id)
         VALUES ($1, $2, 'SOC 2 Change Sample', DATE '2026-01-01', DATE '2026-12-31', 'auditor',
                 'op1', 'eng-req-1', decode(repeat('11', 32), 'hex'),
                 statement_timestamp(), 'op1')",
    )
    .bind(&ws1)
    .bind(eng_id)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO audit_engagement_reviewers
             (workspace_id, engagement_id, member_id, lead, invited_by_member_id)
         VALUES ($1, $2, 'auditor', true, 'op1')",
    )
    .bind(&ws1)
    .bind(eng_id)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO audit_engagement_changes (workspace_id, engagement_id, change_id)
         VALUES ($1, $2, $3::bigint)",
    )
    .bind(&ws1)
    .bind(eng_id)
    .bind(&c1_id)
    .execute(&pool)
    .await
    .unwrap();

    // Reviewer now sees ONLY c1 (and NOT c2).
    let rev_sampled_list = send(&app, Method::GET, CHANGES, Auth::Session(&reviewer), None).await;
    assert_eq!(rev_sampled_list.status, StatusCode::OK);
    assert_eq!(rev_sampled_list.body["total"], 1);
    assert_eq!(rev_sampled_list.body["changes"][0]["id"], c1_id);
    assert!(
        rev_sampled_list.body["changes"][0]["requester"]
            .get("active")
            .is_none()
    );

    let rev_c1 = send(
        &app,
        Method::GET,
        &format!("{CHANGES}/{c1_id}"),
        Auth::Session(&reviewer),
        None,
    )
    .await;
    assert_eq!(rev_c1.status, StatusCode::OK);
    let rev_c2 = send(
        &app,
        Method::GET,
        &format!("{CHANGES}/{c2_id}"),
        Auth::Session(&reviewer),
        None,
    )
    .await;
    assert_eq!(rev_c2.status, StatusCode::NOT_FOUND);
    assert_eq!(rev_c2.text, rev_missing.text);

    // Reviewer can read settings without seeing member active status.
    let set_ws1 = send(
        &app,
        Method::PUT,
        &format!("{CHANGES}/settings"),
        Auth::Session(&op1),
        Some(json!({ "emergencyApprovalWindowHours": 24 })),
    )
    .await;
    assert_eq!(set_ws1.status, StatusCode::OK, "{}", set_ws1.text);
    let rev_settings = send(&app, Method::GET, CHANGES, Auth::Session(&reviewer), None).await;
    assert_eq!(rev_settings.status, StatusCode::OK);
    assert_eq!(
        rev_settings.body["settings"]["emergencyApprovalWindowHours"],
        24
    );
    assert!(
        rev_settings.body["settings"]["updatedBy"]
            .get("active")
            .is_none()
    );

    // Adding a second open engagement (with no changes sampled) keeps the reviewer's session live
    // when the first engagement closes, directly proving our query excludes closed engagements.
    let eng_other = "eng-change-other";
    sqlx::query(
        "INSERT INTO audit_engagements
             (workspace_id, id, title, period_from, period_until, reviewer_member_id,
              created_by_member_id, request_id, request_digest,
              released_at, released_by_member_id)
         VALUES ($1, $2, 'ISO 27001 Other Sample', DATE '2026-01-01', DATE '2026-12-31', 'auditor',
                 'op1', 'eng-req-2', decode(repeat('22', 32), 'hex'),
                 statement_timestamp(), 'op1')",
    )
    .bind(&ws1)
    .bind(eng_other)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO audit_engagement_reviewers
             (workspace_id, engagement_id, member_id, lead, invited_by_member_id)
         VALUES ($1, $2, 'auditor', true, 'op1')",
    )
    .bind(&ws1)
    .bind(eng_other)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "UPDATE audit_engagements
         SET completed_at = statement_timestamp(), completed_by_member_id = 'op1'
         WHERE workspace_id = $1 AND id = $2",
    )
    .bind(&ws1)
    .bind(eng_id)
    .execute(&pool)
    .await
    .unwrap();
    let rev_closed_list = send(&app, Method::GET, CHANGES, Auth::Session(&reviewer), None).await;
    assert_eq!(rev_closed_list.status, StatusCode::OK);
    assert_eq!(rev_closed_list.body["total"], 0);
    let rev_closed_c1 = send(
        &app,
        Method::GET,
        &format!("{CHANGES}/{c1_id}"),
        Auth::Session(&reviewer),
        None,
    )
    .await;
    assert_eq!(rev_closed_c1.status, StatusCode::NOT_FOUND);
    assert_eq!(rev_closed_c1.text, rev_missing.text);

    // Closing the reviewer's last open engagement also ends their session (401).
    sqlx::query(
        "UPDATE audit_engagements
         SET completed_at = statement_timestamp(), completed_by_member_id = 'op1'
         WHERE workspace_id = $1 AND id = $2",
    )
    .bind(&ws1)
    .bind(eng_other)
    .execute(&pool)
    .await
    .unwrap();
    let rev_ended = send(&app, Method::GET, CHANGES, Auth::Session(&reviewer), None).await;
    assert_eq!(rev_ended.status, StatusCode::UNAUTHORIZED);

    // Cross-workspace operator gets 404 with byte-identical body to missing ID.
    let cross_list = send(&app, Method::GET, CHANGES, Auth::Session(&op2), None).await;
    assert_eq!(cross_list.status, StatusCode::OK);
    assert_eq!(cross_list.body["total"], 0);

    let cross_get = send(
        &app,
        Method::GET,
        &format!("{CHANGES}/{c1_id}"),
        Auth::Session(&op2),
        None,
    )
    .await;
    let op2_missing = send(
        &app,
        Method::GET,
        &format!("{CHANGES}/9007199254740991"),
        Auth::Session(&op2),
        None,
    )
    .await;
    assert_eq!(cross_get.status, StatusCode::NOT_FOUND);
    assert_eq!(cross_get.text, op2_missing.text);

    let cross_approve = send(
        &app,
        Method::POST,
        &format!("{CHANGES}/{c1_id}/approve"),
        Auth::Session(&op2),
        Some(json!({ "requestId": "cross-app" })),
    )
    .await;
    let missing_approve = send(
        &app,
        Method::POST,
        &format!("{CHANGES}/9007199254740991/approve"),
        Auth::Session(&op2),
        Some(json!({ "requestId": "missing-app" })),
    )
    .await;
    assert_eq!(cross_approve.status, StatusCode::NOT_FOUND);
    assert_eq!(cross_approve.text, missing_approve.text);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn automation_api_token_records_changes_idempotently_and_enforces_scope_and_creator_rights() {
    let pool = database().await;
    let app = app(&pool);
    let workspace = access::random_token().unwrap();

    // Pure administrator (without ComplianceManager / ProgramManagement) cannot mint record_changes.
    let pure_admin = sign_in_member(
        &pool,
        &app,
        &workspace,
        "pure-admin",
        "Pure Admin",
        Role::Operator,
        &[Preset::Administrator],
    )
    .await;
    let full_op = sign_in_member(
        &pool,
        &app,
        &workspace,
        "full-op",
        "Full Operator",
        Role::Operator,
        &UNCHANGED_INTERNAL_MEMBER,
    )
    .await;

    let register = send(
        &app,
        Method::GET,
        "/api/api-tokens",
        Auth::Session(&full_op),
        None,
    )
    .await;
    assert_eq!(register.status, StatusCode::OK, "{}", register.text);
    let expires_on = register.body["expiry"]["defaultExpiresOn"].clone();

    let escalated = send(
        &app,
        Method::POST,
        "/api/api-tokens",
        Auth::Session(&pure_admin),
        Some(json!({
            "requestId": "tok-escalate",
            "name": "Disallowed change bot",
            "scopes": ["record_changes"],
            "expiresOn": expires_on,
        })),
    )
    .await;
    assert_eq!(escalated.status, StatusCode::FORBIDDEN);
    assert_eq!(escalated.error(), "role_not_allowed");

    // Full operator creates a record_changes token and a read_status token.
    let change_tok_res = send(
        &app,
        Method::POST,
        "/api/api-tokens",
        Auth::Session(&full_op),
        Some(json!({
            "requestId": "tok-chg-1",
            "name": "Terraform Drift Bot",
            "scopes": ["record_changes"],
            "expiresOn": expires_on,
        })),
    )
    .await;
    assert_eq!(
        change_tok_res.status,
        StatusCode::OK,
        "{}",
        change_tok_res.text
    );
    let change_token = change_tok_res.body["value"].as_str().unwrap().to_owned();

    let status_tok_res = send(
        &app,
        Method::POST,
        "/api/api-tokens",
        Auth::Session(&full_op),
        Some(json!({
            "requestId": "tok-status-1",
            "name": "Readonly Bot",
            "scopes": ["read_status"],
            "expiresOn": expires_on,
        })),
    )
    .await;
    let status_token = status_tok_res.body["value"].as_str().unwrap().to_owned();

    let payload = json!({
        "title": "Automated DNS failover update",
        "description": "Switched primary edge CNAME via incident script.",
        "category": "dns-tls-and-email-auth",
        "changeType": "normal",
        "externalRef": "AUTO-9001",
        "outcome": "successful",
        "actualAt": "2026-12-06T16:00:00Z",
    });

    // Session cookie cannot call /api/v1/changes -> 401 api_token_required.
    let with_session = send(
        &app,
        Method::POST,
        V1_CHANGES,
        Auth::Session(&full_op),
        Some(payload.clone()),
    )
    .await;
    assert_eq!(with_session.status, StatusCode::UNAUTHORIZED);
    assert_eq!(with_session.error(), "api_token_required");

    // Wrong scope token -> 403 scope_not_granted.
    let wrong_scope = send(
        &app,
        Method::POST,
        V1_CHANGES,
        Auth::Token(&status_token, Some("key-wrong")),
        Some(payload.clone()),
    )
    .await;
    assert_eq!(wrong_scope.status, StatusCode::FORBIDDEN);
    assert_eq!(wrong_scope.error(), "scope_not_granted");

    // Missing Idempotency-Key -> 400 idempotency_key_required.
    let no_key = send(
        &app,
        Method::POST,
        V1_CHANGES,
        Auth::Token(&change_token, None),
        Some(payload.clone()),
    )
    .await;
    assert_eq!(no_key.status, StatusCode::BAD_REQUEST);
    assert_eq!(no_key.error(), "idempotency_key_required");

    // Valid token + Idempotency-Key creates change with automation_api metadata.
    let created = send(
        &app,
        Method::POST,
        V1_CHANGES,
        Auth::Token(&change_token, Some("auto-key-1")),
        Some(payload.clone()),
    )
    .await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.text);
    let created_id = created.body["change"]["id"].as_str().unwrap().to_owned();
    assert_eq!(created.body["change"]["source"], "automation_api");
    assert_eq!(created.body["change"]["sourceName"], "Terraform Drift Bot");
    assert_eq!(
        created.body["change"]["state"],
        "implemented_without_approval"
    );

    // Replaying exact same key + payload returns 200 OK with same change ID and zero duplicates.
    let replay = send(
        &app,
        Method::POST,
        V1_CHANGES,
        Auth::Token(&change_token, Some("auto-key-1")),
        Some(payload),
    )
    .await;
    assert_eq!(replay.status, StatusCode::OK, "{}", replay.text);
    assert_eq!(replay.body["change"]["id"], created_id);

    // Reusing key with different payload -> 409 idempotency_key_reused.
    let conflict = send(
        &app,
        Method::POST,
        V1_CHANGES,
        Auth::Token(&change_token, Some("auto-key-1")),
        Some(json!({
            "title": "Different automated change",
            "category": "dns-tls-and-email-auth",
            "changeType": "emergency",
        })),
    )
    .await;
    assert_eq!(conflict.status, StatusCode::CONFLICT);
    assert_eq!(conflict.error(), "idempotency_key_reused");

    // Activity records api_token_change_recorded with token name.
    let activity = send(&app, Method::GET, ACTIVITY, Auth::Session(&full_op), None).await;
    assert_eq!(activity.status, StatusCode::OK, "{}", activity.text);
    let token_event = activity.body["events"]
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["kind"] == "api_token_change_recorded")
        .expect("api_token_change_recorded event missing");
    assert_eq!(token_event["apiTokenName"], "Terraform Drift Bot");

    let service = send(
        &app,
        Method::POST,
        "/api/api-tokens",
        Auth::Session(&full_op),
        Some(json!({
            "serviceAccount":true,"requestId":"service-changes","name":"Operations",
            "scopes":["record_changes","rotate_token"],"expiresOn":expires_on
        })),
    )
    .await;
    assert_eq!(service.status, StatusCode::OK);
    let credential = service.body["value"].as_str().unwrap();
    let normal = json!({"title":"Update DNS","category":"dns-tls-and-email-auth","changeType":"normal","submit":true});
    let pending = send(
        &app,
        Method::POST,
        V1_CHANGES,
        Auth::Token(credential, Some("normal")),
        Some(normal.clone()),
    )
    .await;
    assert_eq!(pending.status, StatusCode::CREATED, "{}", pending.text);
    let rotation = send(
        &app,
        Method::POST,
        "/api/v1/service-account/tokens",
        Auth::Token(credential, None),
        Some(json!({"expiresOn":expires_on})),
    )
    .await;
    assert_eq!(rotation.status, StatusCode::OK);
    let replacement = rotation.body["value"].as_str().unwrap();
    let retry = send(
        &app,
        Method::POST,
        V1_CHANGES,
        Auth::Token(replacement, Some("normal")),
        Some(normal),
    )
    .await;
    assert_eq!(retry.status, StatusCode::OK, "{}", retry.text);
    assert_eq!(retry.body["change"]["id"], pending.body["change"]["id"]);
    let emergency=send(&app,Method::POST,V1_CHANGES,Auth::Token(replacement,Some("emergency")),
        Some(json!({"title":"Restore DNS","category":"dns-tls-and-email-auth","changeType":"emergency","outcome":"successful"}))).await;
    assert_eq!(emergency.status, StatusCode::CREATED, "{}", emergency.text);
    for (change, action, code) in [
        (&pending, "approve", "self_approval_not_allowed"),
        (&pending, "reject", "self_approval_not_allowed"),
        (&emergency, "approve", "self_approval_not_allowed"),
        (&emergency, "reject", "self_rejection_not_allowed"),
    ] {
        let id = change.body["change"]["id"].as_str().unwrap();
        let mut input = json!({"requestId":format!("self-{action}-{id}")});
        if action == "reject" {
            input["reason"] = json!("Review required");
        }
        let denied = send(
            &app,
            Method::POST,
            &format!("{CHANGES}/{id}/{action}"),
            Auth::Session(&full_op),
            Some(input),
        )
        .await;
        assert_eq!(denied.status, StatusCode::FORBIDDEN, "{}", denied.text);
        assert_eq!(denied.error(), code);
    }

    let list = send(&app, Method::GET, CHANGES, Auth::Session(&full_op), None).await;
    let rows = list.body["changes"].as_array().unwrap();
    assert!(
        rows.iter()
            .any(|row| row["id"] == pending.body["change"]["id"])
    );
    assert!(
        rows.iter()
            .all(|row| row.get("viewerIsIndependent").is_none()
                && row.get("independentApproverAvailable").is_none())
    );

    let id = emergency.body["change"]["id"].as_str().unwrap();
    let path = format!("{CHANGES}/{id}");
    let detail = send(&app, Method::GET, &path, Auth::Session(&full_op), None).await;
    assert_eq!(detail.body["change"]["viewerIsIndependent"], false);
    assert_eq!(detail.body["change"]["independentApproverAvailable"], false);
    assert!(
        emergency.body["change"]
            .get("viewerIsIndependent")
            .is_none()
    );
    // A different approver blocks the exception, even if the creator already loaded the page.
    sqlx::query(
        "UPDATE workspace_members SET presets=$2 WHERE workspace_id=$1 AND member_id='pure-admin'",
    )
    .bind(&workspace)
    .bind(&UNCHANGED_INTERNAL_MEMBER[..])
    .execute(&pool)
    .await
    .unwrap();
    let other = send(&app, Method::GET, &path, Auth::Session(&pure_admin), None).await;
    assert_eq!(other.body["change"]["viewerIsIndependent"], true);
    assert_eq!(other.body["change"]["independentApproverAvailable"], true);
    let pending_id = pending.body["change"]["id"].as_str().unwrap();
    let review = send(
        &app,
        Method::GET,
        &format!("{CHANGES}/{pending_id}"),
        Auth::Session(&full_op),
        None,
    )
    .await;
    assert_eq!(review.body["change"]["viewerIsIndependent"], false);
    assert_eq!(review.body["change"]["independentApproverAvailable"], true);
    let rejected = send(
        &app,
        Method::POST,
        &format!("{CHANGES}/{pending_id}/reject"),
        Auth::Session(&pure_admin),
        Some(json!({"requestId":"independent-reject","reason":"Needs review"})),
    )
    .await;
    assert_eq!(rejected.status, StatusCode::OK, "{}", rejected.text);
    assert_eq!(rejected.body["change"]["state"], "rejected");
    assert!(rejected.body["change"].get("viewerIsIndependent").is_none());
    assert!(
        rejected.body["change"]
            .get("independentApproverAvailable")
            .is_none()
    );
    let blocked = send(
        &app,
        Method::POST,
        &format!("{path}/close"),
        Auth::Session(&full_op),
        Some(json!({"requestId":"service-blocked-close"})),
    )
    .await;
    assert_eq!(blocked.status, StatusCode::CONFLICT);
    assert_eq!(blocked.error(), "emergency_approval_required");
    sqlx::query(
        "UPDATE workspace_members SET presets=$2 WHERE workspace_id=$1 AND member_id='pure-admin'",
    )
    .bind(&workspace)
    .bind(&[Preset::Administrator][..])
    .execute(&pool)
    .await
    .unwrap();
    let closed = send(
        &app,
        Method::POST,
        &format!("{path}/close"),
        Auth::Session(&full_op),
        Some(json!({"requestId":"service-solo-close"})),
    )
    .await;
    assert_eq!(closed.status, StatusCode::OK, "{}", closed.text);
    assert_eq!(closed.body["change"]["implementedWithoutApproval"], true);

    // Dropping ComplianceManager preset from creator immediately invalidates the record_changes token.
    sqlx::query(
        "UPDATE workspace_members SET presets = $3
         WHERE workspace_id = $1 AND member_id = $2",
    )
    .bind(&workspace)
    .bind("full-op")
    .bind(&[Preset::Administrator][..])
    .execute(&pool)
    .await
    .unwrap();
    let after_demotion = send(
        &app,
        Method::POST,
        V1_CHANGES,
        Auth::Token(&change_token, Some("auto-key-2")),
        Some(json!({
            "title": "Should be refused",
            "category": "cloud-console-and-iam",
            "changeType": "standard",
        })),
    )
    .await;
    assert_eq!(after_demotion.status, StatusCode::UNAUTHORIZED);
    assert_eq!(after_demotion.error(), "api_token_invalid");
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn put_refuses_in_place_edits_once_approved_implemented_closed_or_rejected() {
    let pool = database().await;
    let app = app(&pool);
    let workspace = access::random_token().unwrap();
    let alice = sign_in_member(
        &pool,
        &app,
        &workspace,
        "alice",
        "Alice Operator",
        Role::Operator,
        &UNCHANGED_INTERNAL_MEMBER,
    )
    .await;
    let bob = sign_in_member(
        &pool,
        &app,
        &workspace,
        "bob",
        "Bob Approver",
        Role::Operator,
        &UNCHANGED_INTERNAL_MEMBER,
    )
    .await;

    // 1. Draft edits succeed, clear optional fields when emptied, and record audit context in history.
    let created = send(
        &app,
        Method::POST,
        CHANGES,
        Auth::Session(&alice),
        Some(json!({
            "requestId": "edit-guard-a",
            "title": "Original IAM policy change",
            "description": "Original scoped description",
            "category": "cloud-console-and-iam",
            "changeType": "normal",
            "plannedAt": "2026-12-05T10:00:00Z",
            "riskImpactNote": "Initial risk note",
            "testingNote": "Initial testing note",
            "rollbackPlan": "Restore IAM JSON snapshot",
            "linkedTicketRef": "OPS-100",
        })),
    )
    .await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.text);
    let id_a = created.body["change"]["id"].as_str().unwrap().to_owned();

    let draft_edit = send(
        &app,
        Method::PUT,
        &format!("{CHANGES}/{id_a}"),
        Auth::Session(&alice),
        Some(json!({
            "title": "Refined IAM policy change",
            "description": "Original scoped description",
            "category": "cloud-console-and-iam",
            "changeType": "normal",
            "plannedAt": null,
            "riskImpactNote": "",
            "testingNote": "",
            "rollbackPlan": "",
            "linkedTicketRef": null,
        })),
    )
    .await;
    assert_eq!(draft_edit.status, StatusCode::OK, "{}", draft_edit.text);

    let detail_after_edit = send(
        &app,
        Method::GET,
        &format!("{CHANGES}/{id_a}"),
        Auth::Session(&alice),
        None,
    )
    .await;
    assert_eq!(detail_after_edit.status, StatusCode::OK);
    assert!(detail_after_edit.body["change"]["plannedAt"].is_null());
    assert!(detail_after_edit.body["change"]["linkedTicketRef"].is_null());
    assert_eq!(detail_after_edit.body["change"]["riskImpactNote"], "");
    assert_eq!(detail_after_edit.body["change"]["testingNote"], "");
    assert_eq!(detail_after_edit.body["change"]["rollbackPlan"], "");
    let edit_event = &detail_after_edit.body["history"][0];
    assert_eq!(edit_event["action"], "edited");
    assert!(
        edit_event["note"]
            .as_str()
            .is_some_and(|note| note.to_lowercase().contains("title")),
        "expected edit history note to record changed field context, got: {}",
        edit_event
    );

    // Submit and independently approve -> state = approved.
    let sub = send(
        &app,
        Method::POST,
        &format!("{CHANGES}/{id_a}/submit"),
        Auth::Session(&alice),
        Some(json!({ "requestId": "edit-guard-sub-a" })),
    )
    .await;
    assert_eq!(sub.status, StatusCode::OK, "{}", sub.text);
    let app_res = send(
        &app,
        Method::POST,
        &format!("{CHANGES}/{id_a}/approve"),
        Auth::Session(&bob),
        Some(json!({ "requestId": "edit-guard-app-a" })),
    )
    .await;
    assert_eq!(app_res.status, StatusCode::OK, "{}", app_res.text);
    assert_eq!(app_res.body["change"]["state"], "approved");

    let tamper_payload = json!({
        "title": "Unapproved production IAM escalation",
        "description": "Tampered after approval",
        "category": "cloud-console-and-iam",
        "changeType": "normal",
        "rollbackPlan": "None",
    });

    // Approved: PUT must be refused with 409 invalid_state_transition and preserve approved fields.
    let edit_approved = send(
        &app,
        Method::PUT,
        &format!("{CHANGES}/{id_a}"),
        Auth::Session(&alice),
        Some(tamper_payload.clone()),
    )
    .await;
    assert_eq!(
        (edit_approved.status, edit_approved.error()),
        (StatusCode::CONFLICT, "invalid_state_transition"),
        "approved edit: {}",
        edit_approved.text
    );
    let check_a = send(
        &app,
        Method::GET,
        &format!("{CHANGES}/{id_a}"),
        Auth::Session(&alice),
        None,
    )
    .await;
    assert_eq!(check_a.body["change"]["title"], "Refined IAM policy change");

    // Implemented: PUT must be refused.
    let impl_a = send(
        &app,
        Method::POST,
        &format!("{CHANGES}/{id_a}/implement"),
        Auth::Session(&alice),
        Some(json!({
            "requestId": "edit-guard-impl-a",
            "actualAt": "2026-12-06T10:00:00Z",
            "outcome": "successful",
        })),
    )
    .await;
    assert_eq!(impl_a.status, StatusCode::OK, "{}", impl_a.text);
    let edit_implemented = send(
        &app,
        Method::PUT,
        &format!("{CHANGES}/{id_a}"),
        Auth::Session(&alice),
        Some(tamper_payload.clone()),
    )
    .await;
    assert_eq!(
        (edit_implemented.status, edit_implemented.error()),
        (StatusCode::CONFLICT, "invalid_state_transition"),
        "implemented edit: {}",
        edit_implemented.text
    );

    // Closed: PUT must be refused.
    let close_a = send(
        &app,
        Method::POST,
        &format!("{CHANGES}/{id_a}/close"),
        Auth::Session(&alice),
        Some(json!({ "requestId": "edit-guard-close-a" })),
    )
    .await;
    assert_eq!(close_a.status, StatusCode::OK, "{}", close_a.text);
    let edit_closed = send(
        &app,
        Method::PUT,
        &format!("{CHANGES}/{id_a}"),
        Auth::Session(&alice),
        Some(tamper_payload.clone()),
    )
    .await;
    assert_eq!(
        (edit_closed.status, edit_closed.error()),
        (StatusCode::CONFLICT, "invalid_state_transition"),
        "closed edit: {}",
        edit_closed.text
    );

    // ImplementedWithoutApproval: PUT must be refused.
    let created_b = send(
        &app,
        Method::POST,
        CHANGES,
        Auth::Session(&alice),
        Some(json!({
            "requestId": "edit-guard-b",
            "title": "Unapproved firewall edit",
            "category": "cloud-console-and-iam",
            "changeType": "normal",
        })),
    )
    .await;
    let id_b = created_b.body["change"]["id"].as_str().unwrap().to_owned();
    let impl_b = send(
        &app,
        Method::POST,
        &format!("{CHANGES}/{id_b}/implement"),
        Auth::Session(&alice),
        Some(json!({
            "requestId": "edit-guard-impl-b",
            "actualAt": "2026-12-06T11:00:00Z",
            "outcome": "successful",
        })),
    )
    .await;
    assert_eq!(
        impl_b.body["change"]["state"],
        "implemented_without_approval"
    );
    let edit_unapproved = send(
        &app,
        Method::PUT,
        &format!("{CHANGES}/{id_b}"),
        Auth::Session(&alice),
        Some(tamper_payload.clone()),
    )
    .await;
    assert_eq!(
        (edit_unapproved.status, edit_unapproved.error()),
        (StatusCode::CONFLICT, "invalid_state_transition"),
        "implemented_without_approval edit: {}",
        edit_unapproved.text
    );

    // Rejected: PUT must be refused.
    let created_c = send(
        &app,
        Method::POST,
        CHANGES,
        Auth::Session(&alice),
        Some(json!({
            "requestId": "edit-guard-c",
            "title": "Rejected SSO tweak",
            "category": "idp-and-sso-policies",
            "changeType": "normal",
            "submit": true,
        })),
    )
    .await;
    let id_c = created_c.body["change"]["id"].as_str().unwrap().to_owned();
    let rej_c = send(
        &app,
        Method::POST,
        &format!("{CHANGES}/{id_c}/reject"),
        Auth::Session(&bob),
        Some(json!({ "requestId": "edit-guard-rej-c", "reason": "Insufficient rollback plan" })),
    )
    .await;
    assert_eq!(rej_c.status, StatusCode::OK, "{}", rej_c.text);
    let edit_rejected = send(
        &app,
        Method::PUT,
        &format!("{CHANGES}/{id_c}"),
        Auth::Session(&alice),
        Some(tamper_payload),
    )
    .await;
    assert_eq!(
        (edit_rejected.status, edit_rejected.error()),
        (StatusCode::CONFLICT, "invalid_state_transition"),
        "rejected edit: {}",
        edit_rejected.text
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn emergency_review_window_has_no_default_and_no_upper_bound() {
    let pool = database().await;
    let app = app(&pool);
    let workspace = access::random_token().unwrap();
    let alice = sign_in_member(
        &pool,
        &app,
        &workspace,
        "alice",
        "Alice OnCall",
        Role::Operator,
        &UNCHANGED_INTERNAL_MEMBER,
    )
    .await;
    let bob = sign_in_member(
        &pool,
        &app,
        &workspace,
        "bob",
        "Bob Lead",
        Role::Operator,
        &UNCHANGED_INTERNAL_MEMBER,
    )
    .await;

    // Unset workspace has NO default emergency review window.
    let unset = send(&app, Method::GET, CHANGES, Auth::Session(&alice), None).await;
    assert_eq!(unset.status, StatusCode::OK, "{}", unset.text);
    assert!(
        unset.body["settings"]["emergencyApprovalWindowHours"].is_null(),
        "expected null emergencyApprovalWindowHours before configuration, got: {}",
        unset.text
    );

    // Emergency change implemented while unset shows waiting for review (pending) with no due time.
    let e1 = send(
        &app,
        Method::POST,
        CHANGES,
        Auth::Session(&alice),
        Some(json!({
            "requestId": "emg-unset-1",
            "title": "Emergency WAF rule with unset window",
            "category": "dns-tls-and-email-auth",
            "changeType": "emergency",
        })),
    )
    .await;
    assert_eq!(e1.status, StatusCode::CREATED, "{}", e1.text);
    let e1_id = e1.body["change"]["id"].as_str().unwrap().to_owned();

    let e1_impl = send(
        &app,
        Method::POST,
        &format!("{CHANGES}/{e1_id}/implement"),
        Auth::Session(&alice),
        Some(json!({
            "requestId": "emg-unset-impl-1",
            "actualAt": (Utc::now() - Duration::hours(100)).to_rfc3339(),
            "outcome": "successful",
        })),
    )
    .await;
    assert_eq!(e1_impl.status, StatusCode::OK, "{}", e1_impl.text);
    assert!(e1_impl.body["change"]["emergencyApprovalWindowHours"].is_null());
    assert!(e1_impl.body["change"]["emergencyApprovalDueAt"].is_null());
    assert_eq!(
        e1_impl.body["change"]["emergencyApprovalStatus"], "pending",
        "unconfigured emergency change must wait for review without due time: {}",
        e1_impl.text
    );

    // Approving an emergency change that had no due time must NOT falsely claim approved_on_time.
    let e1_app = send(
        &app,
        Method::POST,
        &format!("{CHANGES}/{e1_id}/approve"),
        Auth::Session(&bob),
        Some(json!({ "requestId": "emg-unset-app-1", "note": "Reviewed post-hoc" })),
    )
    .await;
    assert_eq!(e1_app.status, StatusCode::OK, "{}", e1_app.text);
    assert_eq!(
        e1_app.body["change"]["emergencyApprovalStatus"], "approved",
        "approved emergency change without a deadline must report approved, not approved_on_time: {}",
        e1_app.text
    );

    // Zero and negative values are still refused; values above 720 hours (e.g., 840 = 35 days) succeed.
    for bad in [0, -12] {
        let res = send(
            &app,
            Method::PUT,
            &format!("{CHANGES}/settings"),
            Auth::Session(&alice),
            Some(json!({ "emergencyApprovalWindowHours": bad })),
        )
        .await;
        assert_eq!(res.status, StatusCode::BAD_REQUEST, "bad={bad}");
    }
    let set_840 = send(
        &app,
        Method::PUT,
        &format!("{CHANGES}/settings"),
        Auth::Session(&alice),
        Some(json!({ "emergencyApprovalWindowHours": 840 })),
    )
    .await;
    assert_eq!(set_840.status, StatusCode::OK, "{}", set_840.text);
    assert_eq!(
        set_840.body["settings"]["emergencyApprovalWindowHours"],
        840
    );

    // New emergency change uses the configured 840-hour window.
    let e2 = send(
        &app,
        Method::POST,
        CHANGES,
        Auth::Session(&alice),
        Some(json!({
            "requestId": "emg-840-1",
            "title": "Emergency IAM break-glass under 840h window",
            "category": "cloud-console-and-iam",
            "changeType": "emergency",
        })),
    )
    .await;
    let e2_id = e2.body["change"]["id"].as_str().unwrap().to_owned();
    let e2_impl = send(
        &app,
        Method::POST,
        &format!("{CHANGES}/{e2_id}/implement"),
        Auth::Session(&alice),
        Some(json!({
            "requestId": "emg-840-impl",
            "actualAt": (Utc::now() - Duration::hours(10)).to_rfc3339(),
            "outcome": "successful",
        })),
    )
    .await;
    assert_eq!(e2_impl.status, StatusCode::OK, "{}", e2_impl.text);
    assert_eq!(e2_impl.body["change"]["emergencyApprovalWindowHours"], 840);
    assert!(e2_impl.body["change"]["emergencyApprovalDueAt"].is_string());
    assert_eq!(e2_impl.body["change"]["emergencyApprovalStatus"], "pending");

    let e2_app = send(
        &app,
        Method::POST,
        &format!("{CHANGES}/{e2_id}/approve"),
        Auth::Session(&bob),
        Some(json!({ "requestId": "emg-840-app" })),
    )
    .await;
    assert_eq!(e2_app.status, StatusCode::OK, "{}", e2_app.text);
    assert_eq!(
        e2_app.body["change"]["emergencyApprovalStatus"],
        "approved_on_time"
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn linked_evidence_document_visibility_enforced_for_participant_and_reviewer() {
    let pool = database().await;
    let app = app(&pool);
    let workspace = access::random_token().unwrap();
    let operator = sign_in_member(
        &pool,
        &app,
        &workspace,
        "op",
        "Op Owner",
        Role::Operator,
        &UNCHANGED_INTERNAL_MEMBER,
    )
    .await;
    let participant = sign_in_member(
        &pool,
        &app,
        &workspace,
        "part",
        "Pat Requester",
        Role::Participant,
        &[],
    )
    .await;
    let reviewer = sign_in_member(
        &pool,
        &app,
        &workspace,
        "auditor",
        "External Auditor",
        Role::Reviewer,
        &[],
    )
    .await;

    let restricted_doc = seed_evidence_document_with_classification(
        &pool,
        &workspace,
        "op",
        "doc-restricted",
        "Restricted Firewall Export",
        "fw-secret.pdf",
        "restricted",
        'b',
    )
    .await;
    let selected_doc = seed_evidence_document_with_classification(
        &pool,
        &workspace,
        "op",
        "doc-selected",
        "Selected Audit Proof",
        "selected-proof.pdf",
        "confidential",
        'c',
    )
    .await;

    // Participant requests a change; operator implements it with both evidence documents linked.
    let created = send(
        &app,
        Method::POST,
        CHANGES,
        Auth::Session(&participant),
        Some(json!({
            "requestId": "vis-part-chg",
            "title": "Update production firewall rules",
            "category": "cloud-console-and-iam",
            "changeType": "normal",
            "submit": true,
        })),
    )
    .await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.text);
    let change_id = created.body["change"]["id"].as_str().unwrap().to_owned();

    let approved = send(
        &app,
        Method::POST,
        &format!("{CHANGES}/{change_id}/approve"),
        Auth::Session(&operator),
        Some(json!({ "requestId": "vis-app" })),
    )
    .await;
    assert_eq!(approved.status, StatusCode::OK, "{}", approved.text);

    let implemented = send(
        &app,
        Method::POST,
        &format!("{CHANGES}/{change_id}/implement"),
        Auth::Session(&operator),
        Some(json!({
            "requestId": "vis-impl",
            "actualAt": "2026-12-06T12:00:00Z",
            "outcome": "successful",
            "evidenceDocumentIds": [restricted_doc, selected_doc],
        })),
    )
    .await;
    assert_eq!(implemented.status, StatusCode::OK, "{}", implemented.text);

    // Operator sees both linked documents.
    let op_detail = send(
        &app,
        Method::GET,
        &format!("{CHANGES}/{change_id}"),
        Auth::Session(&operator),
        None,
    )
    .await;
    assert_eq!(op_detail.status, StatusCode::OK);
    assert_eq!(
        op_detail.body["evidenceDocuments"]
            .as_array()
            .unwrap()
            .len(),
        2
    );
    assert_eq!(op_detail.body["change"]["evidenceDocumentCount"], 2);

    // Participant NEVER receives linked evidence document metadata.
    let part_detail = send(
        &app,
        Method::GET,
        &format!("{CHANGES}/{change_id}"),
        Auth::Session(&participant),
        None,
    )
    .await;
    assert_eq!(part_detail.status, StatusCode::OK, "{}", part_detail.text);
    assert_eq!(part_detail.body["evidenceDocuments"], json!([]));
    assert_eq!(part_detail.body["change"]["evidenceDocumentCount"], 0);
    assert!(!part_detail.text.contains("Restricted Firewall Export"));
    assert!(!part_detail.text.contains("fw-secret.pdf"));
    assert!(!part_detail.text.contains("Selected Audit Proof"));

    // Sample the change into an open audit engagement for the reviewer, WITHOUT selecting documents yet.
    let eng_id = "eng-doc-vis";
    sqlx::query(
        "INSERT INTO audit_engagements
             (workspace_id, id, title, period_from, period_until, reviewer_member_id,
              created_by_member_id, request_id, request_digest,
              released_at, released_by_member_id)
         VALUES ($1, $2, 'Doc Visibility Audit', DATE '2026-01-01', DATE '2026-12-31', 'auditor',
                 'op', 'eng-doc-vis-req', decode(repeat('22', 32), 'hex'),
                 statement_timestamp(), 'op')",
    )
    .bind(&workspace)
    .bind(eng_id)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO audit_engagement_reviewers
             (workspace_id, engagement_id, member_id, lead, invited_by_member_id)
         VALUES ($1, $2, 'auditor', true, 'op')",
    )
    .bind(&workspace)
    .bind(eng_id)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO audit_engagement_changes (workspace_id, engagement_id, change_id)
         VALUES ($1, $2, $3::bigint)",
    )
    .bind(&workspace)
    .bind(eng_id)
    .bind(&change_id)
    .execute(&pool)
    .await
    .unwrap();

    // Reviewer sees NO document details while neither version is selected into their engagement.
    let rev_before = send(
        &app,
        Method::GET,
        &format!("{CHANGES}/{change_id}"),
        Auth::Session(&reviewer),
        None,
    )
    .await;
    assert_eq!(rev_before.status, StatusCode::OK, "{}", rev_before.text);
    assert_eq!(rev_before.body["evidenceDocuments"], json!([]));
    assert_eq!(rev_before.body["change"]["evidenceDocumentCount"], 0);
    assert!(!rev_before.text.contains("Restricted Firewall Export"));
    assert!(!rev_before.text.contains("Selected Audit Proof"));

    // Create a control, pin selected_doc v1, and select that version into the reviewer's engagement.
    let ctrl = send(
        &app,
        Method::POST,
        "/api/controls",
        Auth::Session(&operator),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "op",
            "requestId": "vis-ctrl-1",
            "title": "Non-code change control",
            "objective": "Verify non-code change evidence.",
            "scope": "Production",
            "ownerMemberId": "op",
            "applicability": "applicable",
            "nextReviewOn": "2027-03-01",
        })),
    )
    .await;
    assert_eq!(ctrl.status, StatusCode::CREATED, "{}", ctrl.text);
    let ctrl_id = ctrl.body["control"]["id"].as_str().unwrap().to_owned();

    let pin = send(
        &app,
        Method::POST,
        &format!("/api/controls/{ctrl_id}/document-pins"),
        Auth::Session(&operator),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "op",
            "requestId": "vis-pin-1",
            "expectedRevision": 1,
            "documentId": selected_doc,
            "version": 1,
            "evidenceOn": "2026-12-06",
        })),
    )
    .await;
    assert_eq!(pin.status, StatusCode::CREATED, "{}", pin.text);
    let pin_id: i64 = pin.body["pin"]["id"].as_str().unwrap().parse().unwrap();

    sqlx::query(
        "INSERT INTO audit_engagement_document_versions
             (workspace_id, engagement_id, control_id, pin_id, document_id, document_version,
              content_digest, evidence_on)
         SELECT workspace_id, $2, control_id, id, document_id, document_version, content_digest, evidence_on
         FROM control_document_pins
         WHERE workspace_id = $1 AND id = $3",
    )
    .bind(&workspace)
    .bind(eng_id)
    .bind(pin_id)
    .execute(&pool)
    .await
    .unwrap();

    // Reviewer now sees ONLY selected_doc, and still NEVER sees restricted_doc.
    let rev_after = send(
        &app,
        Method::GET,
        &format!("{CHANGES}/{change_id}"),
        Auth::Session(&reviewer),
        None,
    )
    .await;
    assert_eq!(rev_after.status, StatusCode::OK, "{}", rev_after.text);
    let rev_docs = rev_after.body["evidenceDocuments"].as_array().unwrap();
    assert_eq!(rev_docs.len(), 1, "{}", rev_after.text);
    assert_eq!(rev_docs[0]["documentId"], selected_doc);
    assert_eq!(rev_docs[0]["title"], "Selected Audit Proof");
    assert_eq!(rev_after.body["change"]["evidenceDocumentCount"], 1);
    assert!(!rev_after.text.contains("Restricted Firewall Export"));
    assert!(!rev_after.text.contains("fw-secret.pdf"));

    // Withdrawing the selection removes visibility again.
    sqlx::query(
        "UPDATE audit_engagement_document_versions
         SET withdrawn_at = statement_timestamp(), withdrawn_by_member_id = 'op'
         WHERE workspace_id = $1 AND engagement_id = $2 AND pin_id = $3",
    )
    .bind(&workspace)
    .bind(eng_id)
    .bind(pin_id)
    .execute(&pool)
    .await
    .unwrap();
    let rev_withdrawn = send(
        &app,
        Method::GET,
        &format!("{CHANGES}/{change_id}"),
        Auth::Session(&reviewer),
        None,
    )
    .await;
    assert_eq!(rev_withdrawn.status, StatusCode::OK);
    assert_eq!(rev_withdrawn.body["evidenceDocuments"], json!([]));
    assert_eq!(rev_withdrawn.body["change"]["evidenceDocumentCount"], 0);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn rejected_implemented_emergency_change_sets_rejected_approval_status_and_blocks_self_rejection()
 {
    let pool = database().await;
    let app = app(&pool);
    let workspace = access::random_token().unwrap();
    let alice = sign_in_member(
        &pool,
        &app,
        &workspace,
        "alice",
        "Alice OnCall",
        Role::Operator,
        &UNCHANGED_INTERNAL_MEMBER,
    )
    .await;
    let bob = sign_in_member(
        &pool,
        &app,
        &workspace,
        "bob",
        "Bob Approver",
        Role::Operator,
        &UNCHANGED_INTERNAL_MEMBER,
    )
    .await;

    let set_win = send(
        &app,
        Method::PUT,
        &format!("{CHANGES}/settings"),
        Auth::Session(&alice),
        Some(json!({ "emergencyApprovalWindowHours": 24 })),
    )
    .await;
    assert_eq!(set_win.status, StatusCode::OK, "{}", set_win.text);

    let emg = send(
        &app,
        Method::POST,
        CHANGES,
        Auth::Session(&alice),
        Some(json!({
            "requestId": "emg-rej-1",
            "title": "Emergency production DB override",
            "category": "production-database-manual",
            "changeType": "emergency",
        })),
    )
    .await;
    let emg_id = emg.body["change"]["id"].as_str().unwrap().to_owned();

    // Implement 72h ago so it starts overdue.
    let implemented = send(
        &app,
        Method::POST,
        &format!("{CHANGES}/{emg_id}/implement"),
        Auth::Session(&alice),
        Some(json!({
            "requestId": "emg-rej-impl",
            "actualAt": (Utc::now() - Duration::hours(72)).to_rfc3339(),
            "outcome": "successful",
        })),
    )
    .await;
    assert_eq!(implemented.status, StatusCode::OK, "{}", implemented.text);
    assert_eq!(
        implemented.body["change"]["emergencyApprovalStatus"],
        "overdue"
    );

    // Requester cannot self-reject their own implemented emergency change.
    let self_reject = send(
        &app,
        Method::POST,
        &format!("{CHANGES}/{emg_id}/reject"),
        Auth::Session(&alice),
        Some(json!({ "requestId": "emg-self-rej", "reason": "Self rejecting" })),
    )
    .await;
    assert_eq!(
        (self_reject.status, self_reject.error()),
        (StatusCode::FORBIDDEN, "self_rejection_not_allowed"),
        "self-rejection must be refused: {}",
        self_reject.text
    );

    // Independent approver rejects the implemented emergency change; status becomes rejected (never overdue/pending).
    let rejected = send(
        &app,
        Method::POST,
        &format!("{CHANGES}/{emg_id}/reject"),
        Auth::Session(&bob),
        Some(json!({ "requestId": "emg-bob-rej", "reason": "Missing rollback verification" })),
    )
    .await;
    assert_eq!(rejected.status, StatusCode::OK, "{}", rejected.text);
    assert_eq!(rejected.body["change"]["state"], "rejected");
    assert_eq!(
        rejected.body["change"]["emergencyApprovalStatus"], "rejected",
        "rejected emergency change must not stay pending/overdue: {}",
        rejected.text
    );

    let reread = send(
        &app,
        Method::GET,
        &format!("{CHANGES}/{emg_id}"),
        Auth::Session(&bob),
        None,
    )
    .await;
    assert_eq!(reread.body["change"]["emergencyApprovalStatus"], "rejected");
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn csv_import_classifies_normal_without_actual_at_and_evaluates_emergency_window_on_approved_rows()
 {
    let pool = database().await;
    let app = app(&pool);
    let ws_with_window = access::random_token().unwrap();
    let ws_without_window = access::random_token().unwrap();

    let op1 = sign_in_member(
        &pool,
        &app,
        &ws_with_window,
        "op1",
        "Op One",
        Role::Operator,
        &UNCHANGED_INTERNAL_MEMBER,
    )
    .await;
    let op2 = sign_in_member(
        &pool,
        &app,
        &ws_without_window,
        "op2",
        "Op Two",
        Role::Operator,
        &UNCHANGED_INTERNAL_MEMBER,
    )
    .await;

    // Configure 24h emergency window in ws_with_window.
    let set_win = send(
        &app,
        Method::PUT,
        &format!("{CHANGES}/settings"),
        Auth::Session(&op1),
        Some(json!({ "emergencyApprovalWindowHours": 24 })),
    )
    .await;
    assert_eq!(set_win.status, StatusCode::OK, "{}", set_win.text);

    let csv_text = "external_ref,title,category,change_type,actual_at,approved_at,outcome\n\
                    NORM-NO-ACTUAL,Normal missing actual time,cloud-console-and-iam,normal,,2026-12-05T10:00:00Z,successful\n\
                    NORM-PRE-APP,Normal pre-approved,cloud-console-and-iam,normal,2026-12-01T10:00:00Z,2026-12-01T09:00:00Z,successful\n\
                    NORM-LATE-APP,Normal approved after actual,cloud-console-and-iam,normal,2026-12-01T10:00:00Z,2026-12-02T10:00:00Z,successful\n\
                    EMG-LATE,Emergency approved 19 days late,production-database-manual,emergency,2026-12-01T10:00:00Z,2026-12-20T10:00:00Z,successful\n\
                    EMG-ONTIME,Emergency approved within 24h,production-database-manual,emergency,2026-12-01T10:00:00Z,2026-12-01T18:00:00Z,successful\n";

    let commit1 = send(
        &app,
        Method::POST,
        &format!("{CHANGES}/imports"),
        Auth::Session(&op1),
        Some(json!({ "requestId": "csv-class-1", "sourceName": "Jira", "csvText": csv_text })),
    )
    .await;
    assert_eq!(commit1.status, StatusCode::CREATED, "{}", commit1.text);

    let list1 = send(&app, Method::GET, CHANGES, Auth::Session(&op1), None).await;
    let rows1 = list1.body["changes"].as_array().unwrap();
    let find_row = |ext: &str| {
        rows1
            .iter()
            .find(|r| r["externalRef"] == ext)
            .unwrap_or_else(|| panic!("missing {ext}"))
    };

    let norm_no_actual = find_row("NORM-NO-ACTUAL");
    assert_eq!(norm_no_actual["state"], "implemented_without_approval");
    assert_eq!(norm_no_actual["implementedWithoutApproval"], true);

    let norm_pre = find_row("NORM-PRE-APP");
    assert_eq!(norm_pre["state"], "implemented");
    assert_eq!(norm_pre["implementedWithoutApproval"], false);

    let norm_late = find_row("NORM-LATE-APP");
    assert_eq!(norm_late["state"], "implemented_without_approval");
    assert_eq!(norm_late["implementedWithoutApproval"], true);

    let emg_late = find_row("EMG-LATE");
    assert_eq!(emg_late["emergencyApprovalWindowHours"], 24);
    assert!(emg_late["emergencyApprovalDueAt"].is_string());
    assert_eq!(
        emg_late["emergencyApprovalStatus"], "approved_late",
        "late approved emergency CSV row must be approved_late: {}",
        emg_late
    );

    let emg_ontime = find_row("EMG-ONTIME");
    assert_eq!(emg_ontime["emergencyApprovalStatus"], "approved_on_time");

    // In a workspace with NO emergency window configured, approved emergency CSV row must report
    // 'approved' (never falsely 'approved_on_time').
    let unset_csv = "external_ref,title,category,change_type,actual_at,approved_at,outcome\n\
                     EMG-UNSET-APP,Emergency approved with no window,dns-tls-and-email-auth,emergency,2026-12-01T10:00:00Z,2026-12-20T10:00:00Z,successful\n";
    let commit2 = send(
        &app,
        Method::POST,
        &format!("{CHANGES}/imports"),
        Auth::Session(&op2),
        Some(json!({ "requestId": "csv-class-2", "sourceName": "Jira", "csvText": unset_csv })),
    )
    .await;
    assert_eq!(commit2.status, StatusCode::CREATED, "{}", commit2.text);
    let list2 = send(&app, Method::GET, CHANGES, Auth::Session(&op2), None).await;
    let emg_unset = &list2.body["changes"][0];
    assert!(emg_unset["emergencyApprovalDueAt"].is_null());
    assert_eq!(
        emg_unset["emergencyApprovalStatus"], "approved",
        "emergency CSV row without configured window must not claim approved_on_time: {}",
        emg_unset
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn csv_import_commit_conflict_safe_and_system_lookup_active_deterministic() {
    let pool = database().await;
    let app = app(&pool);
    let workspace = access::random_token().unwrap();
    let alice = sign_in_member(
        &pool,
        &app,
        &workspace,
        "alice",
        "Alice Operator",
        Role::Operator,
        &UNCHANGED_INTERNAL_MEMBER,
    )
    .await;

    // Seed a retired entry S1 named "Core Billing", followed by two active entries S2 and S3 with
    // the same name, plus a retired-only entry S4 named "Retired Only System".
    let create_entry = |req_id: &'static str, name: &'static str| {
        let app = app.clone();
        let alice = alice.clone();
        let workspace = workspace.clone();
        async move {
            let res = send(
                &app,
                Method::POST,
                "/api/program/scope",
                Auth::Session(&alice),
                Some(json!({
                    "workspaceId": workspace,
                    "memberId": "alice",
                    "requestId": req_id,
                    "kind": "system",
                    "name": name,
                    "description": "Scope entry for CSV lookup test",
                    "inScopeFrom": "2026-01-01",
                })),
            )
            .await;
            assert_eq!(res.status, StatusCode::CREATED, "{}", res.text);
            (
                res.body["entry"]["id"].as_str().unwrap().to_owned(),
                res.body["entry"]["latestPeriodId"]
                    .as_str()
                    .unwrap()
                    .to_owned(),
            )
        }
    };

    let (s1_id, s1_period) = create_entry("scope-s1", "Core Billing").await;
    let retire_s1 = send(
        &app,
        Method::POST,
        &format!("/api/program/scope/{s1_id}/retirement"),
        Auth::Session(&alice),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "alice",
            "requestId": "retire-s1",
            "periodId": s1_period,
            "retiredOn": "2026-07-01",
            "reason": "Replaced by active Core Billing instance",
        })),
    )
    .await;
    assert_eq!(retire_s1.status, StatusCode::CREATED, "{}", retire_s1.text);

    let (s2_id, _) = create_entry("scope-s2", "Core Billing").await;
    let (_s3_id, _) = create_entry("scope-s3", "Core Billing").await;

    let (s4_id, s4_period) = create_entry("scope-s4", "Retired Only System").await;
    let retire_s4 = send(
        &app,
        Method::POST,
        &format!("/api/program/scope/{s4_id}/retirement"),
        Auth::Session(&alice),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "alice",
            "requestId": "retire-s4",
            "periodId": s4_period,
            "retiredOn": "2026-07-01",
            "reason": "Decommissioned",
        })),
    )
    .await;
    assert_eq!(retire_s4.status, StatusCode::CREATED, "{}", retire_s4.text);

    // Retired-only system (by name or by ID) must NOT resolve in active-only CSV lookup.
    let retired_csv = format!(
        "external_ref,title,category,change_type,system\n\
         RET-1,Change on retired name,cloud-console-and-iam,normal,Retired Only System\n\
         RET-2,Change on retired id,cloud-console-and-iam,normal,{s1_id}\n"
    );
    let retired_preview = send(
        &app,
        Method::POST,
        &format!("{CHANGES}/imports/preview"),
        Auth::Session(&alice),
        Some(json!({ "sourceName": "Jira", "csvText": retired_csv })),
    )
    .await;
    assert_eq!(
        retired_preview.status,
        StatusCode::OK,
        "{}",
        retired_preview.text
    );
    assert_eq!(
        retired_preview.body["summary"]["invalidCount"], 2,
        "retired systems must not resolve in CSV import: {}",
        retired_preview.text
    );

    // "Core Billing" must deterministically resolve to the lowest-ID active entry (S2, not retired S1).
    let active_csv = "external_ref,title,category,change_type,system\n\
                      ACT-1,Billing DB failover,production-database-manual,normal,Core Billing\n";
    let imports_path = format!("{CHANGES}/imports");
    let (r1, r2, r3, r4) = tokio::join!(
        send(
            &app,
            Method::POST,
            &imports_path,
            Auth::Session(&alice),
            Some(
                json!({ "requestId": "concurrent-imp-1", "sourceName": "Jira", "csvText": active_csv })
            ),
        ),
        send(
            &app,
            Method::POST,
            &imports_path,
            Auth::Session(&alice),
            Some(
                json!({ "requestId": "concurrent-imp-1", "sourceName": "Jira", "csvText": active_csv })
            ),
        ),
        send(
            &app,
            Method::POST,
            &imports_path,
            Auth::Session(&alice),
            Some(
                json!({ "requestId": "concurrent-imp-1", "sourceName": "Jira", "csvText": active_csv })
            ),
        ),
        send(
            &app,
            Method::POST,
            &imports_path,
            Auth::Session(&alice),
            Some(
                json!({ "requestId": "concurrent-imp-1", "sourceName": "Jira", "csvText": active_csv })
            ),
        ),
    );
    let mut import_ids = Vec::new();
    for res in [&r1, &r2, &r3, &r4] {
        assert!(
            res.status == StatusCode::CREATED || res.status == StatusCode::OK,
            "concurrent CSV commit with same requestId must replay cleanly, got {}: {}",
            res.status,
            res.text
        );
        import_ids.push(res.body["importId"].as_str().unwrap().to_owned());
    }
    assert!(
        import_ids.iter().all(|id| id == &import_ids[0]),
        "all concurrent replays must return the same importId: {import_ids:?}"
    );

    // Verify created change resolved deterministically to active S2 (not retired S1).
    let list = send(&app, Method::GET, CHANGES, Auth::Session(&alice), None).await;
    assert_eq!(list.body["total"], 1);
    assert_eq!(
        list.body["changes"][0]["systemScopeEntryId"], s2_id,
        "expected deterministic active system S2 ({s2_id}), got: {}",
        list.body["changes"][0]
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn csv_import_accepts_more_than_500_rows_within_body_limit() {
    let pool = database().await;
    let app = app(&pool);
    let workspace = access::random_token().unwrap();
    let alice = sign_in_member(
        &pool,
        &app,
        &workspace,
        "alice",
        "Alice Operator",
        Role::Operator,
        &UNCHANGED_INTERNAL_MEMBER,
    )
    .await;

    let mut lines = Vec::with_capacity(551);
    lines.push("external_ref,title,category,change_type,planned_at".to_owned());
    for i in 1..=550 {
        lines.push(format!(
            "BULK-{i:03},Bulk change row {i},cloud-console-and-iam,normal,2026-12-01T10:00:00Z"
        ));
    }
    let csv_text = lines.join("\n");

    let preview = send(
        &app,
        Method::POST,
        &format!("{CHANGES}/imports/preview"),
        Auth::Session(&alice),
        Some(json!({ "sourceName": "ServiceNow", "csvText": csv_text })),
    )
    .await;
    assert_eq!(preview.status, StatusCode::OK, "{}", preview.text);
    assert_eq!(preview.body["summary"]["totalRows"], 550);
    assert_eq!(preview.body["summary"]["newCount"], 550);
    assert_eq!(preview.body["summary"]["invalidCount"], 0);
    assert_eq!(preview.body["rows"].as_array().unwrap().len(), 550);

    let commit = send(
        &app,
        Method::POST,
        &format!("{CHANGES}/imports"),
        Auth::Session(&alice),
        Some(json!({
            "requestId": "bulk-550-commit",
            "sourceName": "ServiceNow",
            "csvText": csv_text,
        })),
    )
    .await;
    assert_eq!(commit.status, StatusCode::CREATED, "{}", commit.text);
    assert_eq!(commit.body["totalRows"], 550);
    assert_eq!(commit.body["createdCount"], 550);
    assert_eq!(commit.body["duplicateCount"], 0);
    assert_eq!(
        commit.body["createdChangeIds"].as_array().unwrap().len(),
        550
    );

    // Payloads exceeding the shared control import body limit (default 2 MiB) are refused with 413.
    let oversized = send(
        &app,
        Method::POST,
        &format!("{CHANGES}/imports/preview"),
        Auth::Session(&alice),
        Some(json!({
            "sourceName": "ServiceNow",
            "csvText": "x".repeat(2 * 1024 * 1024 + 64),
        })),
    )
    .await;
    assert_eq!(
        (oversized.status, oversized.error()),
        (StatusCode::PAYLOAD_TOO_LARGE, "import_too_large"),
        "{}",
        oversized.text
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn put_refuses_edits_while_awaiting_approval_for_requester_and_other_operator() {
    let pool = database().await;
    let app = app(&pool);
    let workspace = access::random_token().unwrap();
    let alice = sign_in_member(
        &pool,
        &app,
        &workspace,
        "alice",
        "Alice Requester",
        Role::Operator,
        &UNCHANGED_INTERNAL_MEMBER,
    )
    .await;
    let bob = sign_in_member(
        &pool,
        &app,
        &workspace,
        "bob",
        "Bob Approver",
        Role::Operator,
        &UNCHANGED_INTERNAL_MEMBER,
    )
    .await;
    let sam = sign_in_member(
        &pool,
        &app,
        &workspace,
        "sam",
        "Sam Participant",
        Role::Participant,
        &UNCHANGED_INTERNAL_MEMBER,
    )
    .await;

    // 1. Operator creates and submits a Normal change -> awaiting_approval.
    let created = send(
        &app,
        Method::POST,
        CHANGES,
        Auth::Session(&alice),
        Some(json!({
            "requestId": "awaiting-edit-op-create",
            "title": "Rotate IdP SAML signing certificate",
            "description": "Replace expiring SAML certificate for SSO.",
            "category": "idp-and-sso-policies",
            "changeType": "normal",
            "rollbackPlan": "Re-activate prior signing certificate in IdP console.",
        })),
    )
    .await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.text);
    let change_id = created.body["change"]["id"].as_str().unwrap().to_owned();

    let submitted = send(
        &app,
        Method::POST,
        &format!("{CHANGES}/{change_id}/submit"),
        Auth::Session(&alice),
        Some(json!({ "requestId": "awaiting-edit-op-submit" })),
    )
    .await;
    assert_eq!(submitted.status, StatusCode::OK, "{}", submitted.text);
    assert_eq!(submitted.body["change"]["state"], "awaiting_approval");

    let rewrite_payload = json!({
        "title": "Tampered IAM admin escalation",
        "description": "Unreviewed rewrite during approval review.",
        "category": "cloud-console-and-iam",
        "changeType": "standard",
        "rollbackPlan": "None",
    });

    // Requester operator receives 409 invalid_state_transition.
    let edit_by_requester = send(
        &app,
        Method::PUT,
        &format!("{CHANGES}/{change_id}"),
        Auth::Session(&alice),
        Some(rewrite_payload.clone()),
    )
    .await;
    assert_eq!(
        (edit_by_requester.status, edit_by_requester.error()),
        (StatusCode::CONFLICT, "invalid_state_transition"),
        "requester edit while awaiting_approval: {}",
        edit_by_requester.text
    );

    // Another operator also receives 409 invalid_state_transition.
    let edit_by_other = send(
        &app,
        Method::PUT,
        &format!("{CHANGES}/{change_id}"),
        Auth::Session(&bob),
        Some(rewrite_payload.clone()),
    )
    .await;
    assert_eq!(
        (edit_by_other.status, edit_by_other.error()),
        (StatusCode::CONFLICT, "invalid_state_transition"),
        "other operator edit while awaiting_approval: {}",
        edit_by_other.text
    );

    // Read back: row is completely unchanged and no edited history event was appended.
    let read_back = send(
        &app,
        Method::GET,
        &format!("{CHANGES}/{change_id}"),
        Auth::Session(&bob),
        None,
    )
    .await;
    assert_eq!(read_back.status, StatusCode::OK, "{}", read_back.text);
    assert_eq!(
        read_back.body["change"]["title"],
        "Rotate IdP SAML signing certificate"
    );
    assert_eq!(
        read_back.body["change"]["description"],
        "Replace expiring SAML certificate for SSO."
    );
    assert_eq!(read_back.body["change"]["category"], "idp-and-sso-policies");
    assert_eq!(read_back.body["change"]["changeType"], "normal");
    assert_eq!(read_back.body["change"]["state"], "awaiting_approval");
    assert_eq!(
        read_back.body["change"]["rollbackPlan"],
        "Re-activate prior signing certificate in IdP console."
    );
    assert!(
        read_back.body["history"]
            .as_array()
            .unwrap()
            .iter()
            .all(|ev| ev["action"] != "edited"),
        "refused PUT must not record an edited history event: {}",
        read_back.body["history"]
    );

    // Independent approval still succeeds on the unchanged record.
    let approved = send(
        &app,
        Method::POST,
        &format!("{CHANGES}/{change_id}/approve"),
        Auth::Session(&bob),
        Some(json!({
            "requestId": "awaiting-edit-op-approve",
            "note": "Verified certificate rollover plan.",
        })),
    )
    .await;
    assert_eq!(approved.status, StatusCode::OK, "{}", approved.text);
    assert_eq!(approved.body["change"]["state"], "approved");
    assert_eq!(
        approved.body["change"]["title"],
        "Rotate IdP SAML signing certificate"
    );
    assert_eq!(approved.body["change"]["changeType"], "normal");

    // 2. Participant requester and operator are likewise refused on a submitted Participant change.
    let part_created = send(
        &app,
        Method::POST,
        CHANGES,
        Auth::Session(&sam),
        Some(json!({
            "requestId": "awaiting-edit-part-create",
            "title": "Update marketing DNS TXT record",
            "description": "Add SPF include entry.",
            "category": "dns-tls-and-email-auth",
            "changeType": "normal",
            "submit": true,
        })),
    )
    .await;
    assert_eq!(
        part_created.status,
        StatusCode::CREATED,
        "{}",
        part_created.text
    );
    let part_id = part_created.body["change"]["id"]
        .as_str()
        .unwrap()
        .to_owned();

    let part_edit = send(
        &app,
        Method::PUT,
        &format!("{CHANGES}/{part_id}"),
        Auth::Session(&sam),
        Some(rewrite_payload.clone()),
    )
    .await;
    assert_eq!(
        (part_edit.status, part_edit.error()),
        (StatusCode::CONFLICT, "invalid_state_transition"),
        "participant edit while awaiting_approval: {}",
        part_edit.text
    );

    let op_edit_part = send(
        &app,
        Method::PUT,
        &format!("{CHANGES}/{part_id}"),
        Auth::Session(&bob),
        Some(rewrite_payload),
    )
    .await;
    assert_eq!(
        (op_edit_part.status, op_edit_part.error()),
        (StatusCode::CONFLICT, "invalid_state_transition"),
        "operator edit of participant change while awaiting_approval: {}",
        op_edit_part.text
    );

    let part_approved = send(
        &app,
        Method::POST,
        &format!("{CHANGES}/{part_id}/approve"),
        Auth::Session(&bob),
        Some(json!({ "requestId": "awaiting-edit-part-approve" })),
    )
    .await;
    assert_eq!(
        part_approved.status,
        StatusCode::OK,
        "{}",
        part_approved.text
    );
    assert_eq!(part_approved.body["change"]["state"], "approved");
    assert_eq!(
        part_approved.body["change"]["title"],
        "Update marketing DNS TXT record"
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn put_settings_rejects_overflowing_emergency_window_and_preserves_saved_setting() {
    let pool = database().await;
    let app = app(&pool);
    let workspace = access::random_token().unwrap();
    let alice = sign_in_member(
        &pool,
        &app,
        &workspace,
        "alice",
        "Alice Operator",
        Role::Operator,
        &UNCHANGED_INTERNAL_MEMBER,
    )
    .await;

    // 1. When unset, i32::MAX is rejected with 400 invalid_request and nothing is saved.
    let overflow_unset = send(
        &app,
        Method::PUT,
        &format!("{CHANGES}/settings"),
        Auth::Session(&alice),
        Some(json!({ "emergencyApprovalWindowHours": i32::MAX })),
    )
    .await;
    assert_eq!(
        (overflow_unset.status, overflow_unset.error()),
        (StatusCode::BAD_REQUEST, "invalid_request"),
        "expected 400 invalid_request for i32::MAX when unset: {}",
        overflow_unset.text
    );

    let after_unset = send(&app, Method::GET, CHANGES, Auth::Session(&alice), None).await;
    assert_eq!(after_unset.status, StatusCode::OK, "{}", after_unset.text);
    assert!(
        after_unset.body["settings"]["emergencyApprovalWindowHours"].is_null(),
        "rejected i32::MAX must leave unset settings null: {}",
        after_unset.text
    );

    // 2. Save a valid window (24h), then send i32::MAX -> 400 invalid_request and 24h stays saved.
    let saved_24 = send(
        &app,
        Method::PUT,
        &format!("{CHANGES}/settings"),
        Auth::Session(&alice),
        Some(json!({ "emergencyApprovalWindowHours": 24 })),
    )
    .await;
    assert_eq!(saved_24.status, StatusCode::OK, "{}", saved_24.text);
    assert_eq!(
        saved_24.body["settings"]["emergencyApprovalWindowHours"],
        24
    );

    let overflow_set = send(
        &app,
        Method::PUT,
        &format!("{CHANGES}/settings"),
        Auth::Session(&alice),
        Some(json!({ "emergencyApprovalWindowHours": i32::MAX })),
    )
    .await;
    assert_eq!(
        (overflow_set.status, overflow_set.error()),
        (StatusCode::BAD_REQUEST, "invalid_request"),
        "expected 400 invalid_request for i32::MAX when already set: {}",
        overflow_set.text
    );

    let after_set = send(&app, Method::GET, CHANGES, Auth::Session(&alice), None).await;
    assert_eq!(after_set.status, StatusCode::OK, "{}", after_set.text);
    assert_eq!(
        after_set.body["settings"]["emergencyApprovalWindowHours"], 24,
        "rejected i32::MAX must leave previously saved setting unchanged: {}",
        after_set.text
    );

    // 3. No invented domain upper cap: a multi-year window within RFC 3339 still succeeds.
    let saved_large = send(
        &app,
        Method::PUT,
        &format!("{CHANGES}/settings"),
        Auth::Session(&alice),
        Some(json!({ "emergencyApprovalWindowHours": 8760 })),
    )
    .await;
    assert_eq!(saved_large.status, StatusCode::OK, "{}", saved_large.text);
    assert_eq!(
        saved_large.body["settings"]["emergencyApprovalWindowHours"],
        8760
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn return_to_draft_enforces_roles_state_history_and_replay() {
    let pool = database().await;
    let app = app(&pool);
    let workspace = access::random_token().unwrap();
    let other_workspace = access::random_token().unwrap();

    let operator = sign_in_member(
        &pool,
        &app,
        &workspace,
        "priya",
        "Priya Operator",
        Role::Operator,
        &UNCHANGED_INTERNAL_MEMBER,
    )
    .await;
    let approver = sign_in_member(
        &pool,
        &app,
        &workspace,
        "alex",
        "Alex Approver",
        Role::Operator,
        &UNCHANGED_INTERNAL_MEMBER,
    )
    .await;
    let admin_only = sign_in_member(
        &pool,
        &app,
        &workspace,
        "ada",
        "Ada Admin",
        Role::Operator,
        &[Preset::Administrator],
    )
    .await;
    let author = sign_in_member(
        &pool,
        &app,
        &workspace,
        "sam",
        "Sam Participant",
        Role::Participant,
        &[],
    )
    .await;
    let other_participant = sign_in_member(
        &pool,
        &app,
        &workspace,
        "mira",
        "Mira Participant",
        Role::Participant,
        &[],
    )
    .await;
    let reviewer = sign_in_member(
        &pool,
        &app,
        &workspace,
        "daniel",
        "Daniel Reviewer",
        Role::Reviewer,
        &[],
    )
    .await;
    let tester = sign_in_member(
        &pool,
        &app,
        &workspace,
        "lena",
        "Lena Tester",
        Role::Tester,
        &[],
    )
    .await;
    let outsider = sign_in_member(
        &pool,
        &app,
        &other_workspace,
        "carol",
        "Carol Outsider",
        Role::Operator,
        &UNCHANGED_INTERNAL_MEMBER,
    )
    .await;

    // 1. Participant author creates and submits a normal change -> awaiting_approval.
    let created = send(
        &app,
        Method::POST,
        CHANGES,
        Auth::Session(&author),
        Some(json!({
            "requestId": "rtd-create-1",
            "title": "Tighten egress firewall",
            "description": "Limit outbound traffic to approved payment CIDRs.",
            "category": "cloud-console-and-iam",
            "changeType": "normal",
            "submit": true,
        })),
    )
    .await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.text);
    let change_id = created.body["change"]["id"].as_str().unwrap().to_owned();
    assert_eq!(created.body["change"]["state"], "awaiting_approval");

    // 2. Disallowed roles receive 403 role_not_allowed.
    for (label, cookie) in [
        ("admin-only", &admin_only),
        ("reviewer", &reviewer),
        ("tester", &tester),
    ] {
        let denied = send(
            &app,
            Method::POST,
            &format!("{CHANGES}/{change_id}/return-to-draft"),
            Auth::Session(cookie),
            Some(json!({ "requestId": format!("rtd-denied-{label}") })),
        )
        .await;
        assert_eq!(
            (denied.status, denied.error()),
            (StatusCode::FORBIDDEN, "role_not_allowed"),
            "{label}: {}",
            denied.text
        );
    }

    // 3. Another participant and a cross-workspace operator receive byte-identical 404.
    let missing_resp = send(
        &app,
        Method::POST,
        &format!("{CHANGES}/999999999/return-to-draft"),
        Auth::Session(&outsider),
        Some(json!({ "requestId": "rtd-missing" })),
    )
    .await;
    assert_eq!(missing_resp.status, StatusCode::NOT_FOUND);

    let cross_ws = send(
        &app,
        Method::POST,
        &format!("{CHANGES}/{change_id}/return-to-draft"),
        Auth::Session(&outsider),
        Some(json!({ "requestId": "rtd-cross-ws" })),
    )
    .await;
    assert_eq!(cross_ws.status, StatusCode::NOT_FOUND);
    assert_eq!(cross_ws.text, missing_resp.text);

    let other_part = send(
        &app,
        Method::POST,
        &format!("{CHANGES}/{change_id}/return-to-draft"),
        Auth::Session(&other_participant),
        Some(json!({ "requestId": "rtd-other-part" })),
    )
    .await;
    assert_eq!(other_part.status, StatusCode::NOT_FOUND);
    assert_eq!(other_part.text, missing_resp.text);

    // 4. Author returns the change to draft with a note; history preserves submission + return.
    let returned = send(
        &app,
        Method::POST,
        &format!("{CHANGES}/{change_id}/return-to-draft"),
        Auth::Session(&author),
        Some(json!({
            "requestId": "rtd-author-1",
            "note": "Adding staging rollback verification details.",
        })),
    )
    .await;
    assert_eq!(returned.status, StatusCode::OK, "{}", returned.text);
    assert_eq!(returned.body["change"]["state"], "draft");
    assert!(returned.body["change"]["submittedAt"].is_null());
    assert!(returned.body["change"]["submittedBy"].is_null());

    // Exact replay returns 200; reused requestId with different note returns 409 request_id_reused.
    let replayed = send(
        &app,
        Method::POST,
        &format!("{CHANGES}/{change_id}/return-to-draft"),
        Auth::Session(&author),
        Some(json!({
            "requestId": "rtd-author-1",
            "note": "Adding staging rollback verification details.",
        })),
    )
    .await;
    assert_eq!(replayed.status, StatusCode::OK, "{}", replayed.text);
    assert_eq!(replayed.body["change"]["state"], "draft");

    let reused = send(
        &app,
        Method::POST,
        &format!("{CHANGES}/{change_id}/return-to-draft"),
        Auth::Session(&author),
        Some(json!({
            "requestId": "rtd-author-1",
            "note": "Different note",
        })),
    )
    .await;
    assert_eq!(
        (reused.status, reused.error()),
        (StatusCode::CONFLICT, "request_id_reused"),
        "{}",
        reused.text
    );

    // Returning again while already in draft is refused with 409 invalid_state_transition.
    let from_draft = send(
        &app,
        Method::POST,
        &format!("{CHANGES}/{change_id}/return-to-draft"),
        Auth::Session(&author),
        Some(json!({ "requestId": "rtd-from-draft" })),
    )
    .await;
    assert_eq!(
        (from_draft.status, from_draft.error()),
        (StatusCode::CONFLICT, "invalid_state_transition"),
        "{}",
        from_draft.text
    );

    // History keeps created -> submitted -> returned_to_draft (newest first) and Activity logs it.
    let detail = send(
        &app,
        Method::GET,
        &format!("{CHANGES}/{change_id}"),
        Auth::Session(&operator),
        None,
    )
    .await;
    assert_eq!(detail.status, StatusCode::OK, "{}", detail.text);
    let history = detail.body["history"].as_array().unwrap();
    let actions: Vec<&str> = history
        .iter()
        .map(|entry| entry["action"].as_str().unwrap())
        .collect();
    assert_eq!(actions, vec!["returned_to_draft", "submitted", "created"]);
    assert_eq!(history[0]["fromState"], "awaiting_approval");
    assert_eq!(history[0]["toState"], "draft");
    assert_eq!(
        history[0]["note"],
        "Adding staging rollback verification details."
    );

    let activity = send(&app, Method::GET, ACTIVITY, Auth::Session(&operator), None).await;
    assert_eq!(activity.status, StatusCode::OK, "{}", activity.text);
    let activity_kinds: Vec<&str> = activity.body["events"]
        .as_array()
        .unwrap()
        .iter()
        .map(|event| event["kind"].as_str().unwrap())
        .collect();
    assert!(
        activity_kinds.contains(&"change_record_returned_to_draft"),
        "expected change_record_returned_to_draft in {activity_kinds:?}"
    );

    // 5. Draft is editable again, can be re-submitted, and an operator can return it to draft too.
    let edited = send(
        &app,
        Method::PUT,
        &format!("{CHANGES}/{change_id}"),
        Auth::Session(&author),
        Some(json!({
            "title": "Tighten egress firewall (updated)",
            "description": "Limit outbound traffic to approved payment CIDRs with verified rollback.",
            "category": "cloud-console-and-iam",
            "changeType": "normal",
            "rollbackPlan": "Restore previous security group rule set.",
            "checklist": [true, true, true, false, false, false],
        })),
    )
    .await;
    assert_eq!(edited.status, StatusCode::OK, "{}", edited.text);

    let resubmitted = send(
        &app,
        Method::POST,
        &format!("{CHANGES}/{change_id}/submit"),
        Auth::Session(&author),
        Some(json!({ "requestId": "rtd-resubmit-1" })),
    )
    .await;
    assert_eq!(resubmitted.status, StatusCode::OK, "{}", resubmitted.text);
    assert_eq!(resubmitted.body["change"]["state"], "awaiting_approval");

    let operator_return = send(
        &app,
        Method::POST,
        &format!("{CHANGES}/{change_id}/return-to-draft"),
        Auth::Session(&operator),
        Some(json!({ "requestId": "rtd-operator-1", "note": "Need target system selected." })),
    )
    .await;
    assert_eq!(
        operator_return.status,
        StatusCode::OK,
        "{}",
        operator_return.text
    );
    assert_eq!(operator_return.body["change"]["state"], "draft");

    // 6. Re-submit and move through approved -> implemented -> closed: return-to-draft is refused in every post-approval state.
    let resubmit2 = send(
        &app,
        Method::POST,
        &format!("{CHANGES}/{change_id}/submit"),
        Auth::Session(&operator),
        Some(json!({ "requestId": "rtd-resubmit-2" })),
    )
    .await;
    assert_eq!(resubmit2.status, StatusCode::OK, "{}", resubmit2.text);

    let approved = send(
        &app,
        Method::POST,
        &format!("{CHANGES}/{change_id}/approve"),
        Auth::Session(&approver),
        Some(json!({ "requestId": "rtd-approve-1" })),
    )
    .await;
    assert_eq!(approved.status, StatusCode::OK, "{}", approved.text);

    let from_approved = send(
        &app,
        Method::POST,
        &format!("{CHANGES}/{change_id}/return-to-draft"),
        Auth::Session(&operator),
        Some(json!({ "requestId": "rtd-from-approved" })),
    )
    .await;
    assert_eq!(
        (from_approved.status, from_approved.error()),
        (StatusCode::CONFLICT, "invalid_state_transition")
    );

    let implemented = send(
        &app,
        Method::POST,
        &format!("{CHANGES}/{change_id}/implement"),
        Auth::Session(&operator),
        Some(json!({
            "requestId": "rtd-impl-1",
            "actualAt": "2026-12-10T10:00:00Z",
            "outcome": "successful",
        })),
    )
    .await;
    assert_eq!(implemented.status, StatusCode::OK, "{}", implemented.text);

    let from_implemented = send(
        &app,
        Method::POST,
        &format!("{CHANGES}/{change_id}/return-to-draft"),
        Auth::Session(&operator),
        Some(json!({ "requestId": "rtd-from-implemented" })),
    )
    .await;
    assert_eq!(
        (from_implemented.status, from_implemented.error()),
        (StatusCode::CONFLICT, "invalid_state_transition")
    );

    let closed = send(
        &app,
        Method::POST,
        &format!("{CHANGES}/{change_id}/close"),
        Auth::Session(&operator),
        Some(json!({ "requestId": "rtd-close-1" })),
    )
    .await;
    assert_eq!(closed.status, StatusCode::OK, "{}", closed.text);

    let from_closed = send(
        &app,
        Method::POST,
        &format!("{CHANGES}/{change_id}/return-to-draft"),
        Auth::Session(&operator),
        Some(json!({ "requestId": "rtd-from-closed" })),
    )
    .await;
    assert_eq!(
        (from_closed.status, from_closed.error()),
        (StatusCode::CONFLICT, "invalid_state_transition")
    );

    // 7. Rejected change cannot be returned to draft either.
    let rejected_seed = send(
        &app,
        Method::POST,
        CHANGES,
        Auth::Session(&operator),
        Some(json!({
            "requestId": "rtd-create-rej",
            "title": "Rejected test change",
            "description": "Will be rejected.",
            "category": "dns-tls-and-email-auth",
            "changeType": "normal",
            "submit": true,
        })),
    )
    .await;
    assert_eq!(rejected_seed.status, StatusCode::CREATED);
    let rej_id = rejected_seed.body["change"]["id"].as_str().unwrap();
    let rejected = send(
        &app,
        Method::POST,
        &format!("{CHANGES}/{rej_id}/reject"),
        Auth::Session(&approver),
        Some(json!({ "requestId": "rtd-rej-1", "reason": "Incomplete rollback plan." })),
    )
    .await;
    assert_eq!(rejected.status, StatusCode::OK);
    let from_rejected = send(
        &app,
        Method::POST,
        &format!("{CHANGES}/{rej_id}/return-to-draft"),
        Auth::Session(&operator),
        Some(json!({ "requestId": "rtd-from-rejected" })),
    )
    .await;
    assert_eq!(
        (from_rejected.status, from_rejected.error()),
        (StatusCode::CONFLICT, "invalid_state_transition")
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn checklist_steps_four_to_six_derive_from_approval_implementation_and_closure() {
    let pool = database().await;
    let app = app(&pool);
    let workspace = access::random_token().unwrap();

    let alice = sign_in_member(
        &pool,
        &app,
        &workspace,
        "alice",
        "Alice Operator",
        Role::Operator,
        &UNCHANGED_INTERNAL_MEMBER,
    )
    .await;
    let bob = sign_in_member(
        &pool,
        &app,
        &workspace,
        "bob",
        "Bob Approver",
        Role::Operator,
        &UNCHANGED_INTERNAL_MEMBER,
    )
    .await;

    // 1. Normal change: title + description + riskImpactNote fill steps 1–2; steps 4–6 start false even if caller sent true.
    let created = send(
        &app,
        Method::POST,
        CHANGES,
        Auth::Session(&alice),
        Some(json!({
            "requestId": "chk-normal-create",
            "title": "Rotate SSO certificate",
            "description": "Replace expiring SAML signing certificate.",
            "category": "idp-and-sso-policies",
            "changeType": "normal",
            "riskImpactNote": "Touches operator SSO assertion validation.",
            "checklist": [false, false, true, true, true, true],
        })),
    )
    .await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.text);
    let id = created.body["change"]["id"].as_str().unwrap().to_owned();
    assert_eq!(
        created.body["change"]["checklist"],
        json!([true, true, false, false, false, false])
    );

    let submitted = send(
        &app,
        Method::POST,
        &format!("{CHANGES}/{id}/submit"),
        Auth::Session(&alice),
        Some(json!({ "requestId": "chk-normal-submit" })),
    )
    .await;
    assert_eq!(submitted.status, StatusCode::OK, "{}", submitted.text);
    assert_eq!(
        submitted.body["change"]["checklist"],
        json!([true, true, false, false, false, false])
    );

    // After independent approval -> step 4 becomes true.
    let approved = send(
        &app,
        Method::POST,
        &format!("{CHANGES}/{id}/approve"),
        Auth::Session(&bob),
        Some(json!({ "requestId": "chk-normal-approve" })),
    )
    .await;
    assert_eq!(approved.status, StatusCode::OK, "{}", approved.text);
    assert_eq!(
        approved.body["change"]["checklist"],
        json!([true, true, false, true, false, false])
    );

    // After implementation -> step 5 becomes true.
    let implemented = send(
        &app,
        Method::POST,
        &format!("{CHANGES}/{id}/implement"),
        Auth::Session(&alice),
        Some(json!({
            "requestId": "chk-normal-impl",
            "actualAt": "2026-12-10T11:00:00Z",
            "outcome": "successful",
        })),
    )
    .await;
    assert_eq!(implemented.status, StatusCode::OK, "{}", implemented.text);
    assert_eq!(
        implemented.body["change"]["checklist"],
        json!([true, true, false, true, true, false])
    );

    // After closure -> step 6 becomes true.
    let closed = send(
        &app,
        Method::POST,
        &format!("{CHANGES}/{id}/close"),
        Auth::Session(&alice),
        Some(json!({ "requestId": "chk-normal-close" })),
    )
    .await;
    assert_eq!(closed.status, StatusCode::OK, "{}", closed.text);
    assert_eq!(
        closed.body["change"]["checklist"],
        json!([true, true, false, true, true, true])
    );

    // 2. Normal change implemented without approval: step 4 stays false, step 5 is true, step 6 becomes true on close.
    let unapproved_created = send(
        &app,
        Method::POST,
        CHANGES,
        Auth::Session(&alice),
        Some(json!({
            "requestId": "chk-unapp-create",
            "title": "Direct firewall rule edit",
            "description": "Applied without pre-approval.",
            "category": "cloud-console-and-iam",
            "changeType": "normal",
        })),
    )
    .await;
    let unapp_id = unapproved_created.body["change"]["id"].as_str().unwrap();
    let unapp_impl = send(
        &app,
        Method::POST,
        &format!("{CHANGES}/{unapp_id}/implement"),
        Auth::Session(&alice),
        Some(json!({
            "requestId": "chk-unapp-impl",
            "actualAt": "2026-12-10T11:30:00Z",
            "outcome": "successful",
        })),
    )
    .await;
    assert_eq!(unapp_impl.status, StatusCode::OK, "{}", unapp_impl.text);
    assert_eq!(
        unapp_impl.body["change"]["checklist"],
        json!([true, false, false, false, true, false])
    );

    // 3. Pre-approved standard change gets step 4 true upon submission (empty description leaves step 1 false).
    let std_created = send(
        &app,
        Method::POST,
        CHANGES,
        Auth::Session(&alice),
        Some(json!({
            "requestId": "chk-std-create",
            "title": "Routine DNS record update",
            "description": "",
            "category": "dns-tls-and-email-auth",
            "changeType": "standard",
            "riskImpactNote": "Low-risk TTL change.",
            "submit": true,
        })),
    )
    .await;
    assert_eq!(
        std_created.status,
        StatusCode::CREATED,
        "{}",
        std_created.text
    );
    assert_eq!(
        std_created.body["change"]["checklist"],
        json!([false, true, false, true, false, false])
    );

    // 4. Emergency change implemented before approval: step 5 turns true first, step 4 turns true on follow-up approval.
    let em_created = send(
        &app,
        Method::POST,
        CHANGES,
        Auth::Session(&alice),
        Some(json!({
            "requestId": "chk-em-create",
            "title": "Emergency egress block",
            "description": "Block compromised endpoint.",
            "category": "cloud-console-and-iam",
            "changeType": "emergency",
            "testingNote": "Verified rule syntax in dry-run check.",
            "rollbackPlan": "Remove temporary egress deny rule.",
        })),
    )
    .await;
    let em_id = em_created.body["change"]["id"].as_str().unwrap();
    let em_impl = send(
        &app,
        Method::POST,
        &format!("{CHANGES}/{em_id}/implement"),
        Auth::Session(&alice),
        Some(json!({
            "requestId": "chk-em-impl",
            "actualAt": "2026-12-10T12:00:00Z",
            "outcome": "successful",
        })),
    )
    .await;
    assert_eq!(em_impl.status, StatusCode::OK, "{}", em_impl.text);
    assert_eq!(
        em_impl.body["change"]["checklist"],
        json!([true, false, true, false, true, false])
    );

    let em_approved = send(
        &app,
        Method::POST,
        &format!("{CHANGES}/{em_id}/approve"),
        Auth::Session(&bob),
        Some(json!({ "requestId": "chk-em-approve" })),
    )
    .await;
    assert_eq!(em_approved.status, StatusCode::OK, "{}", em_approved.text);
    assert_eq!(
        em_approved.body["change"]["checklist"],
        json!([true, false, true, true, true, false])
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn sole_operator_can_close_implemented_emergency_change_without_approval_while_second_approver_blocks_early_close()
 {
    let pool = database().await;
    let app = app(&pool);
    let workspace = access::random_token().unwrap();

    let alice = sign_in_member(
        &pool,
        &app,
        &workspace,
        "alice",
        "Alice Sole Operator",
        Role::Operator,
        &UNCHANGED_INTERNAL_MEMBER,
    )
    .await;
    // An Administrator-only operator cannot approve changes, so Alice remains the sole approver.
    let _admin_only = sign_in_member(
        &pool,
        &app,
        &workspace,
        "ada",
        "Ada Admin",
        Role::Operator,
        &[Preset::Administrator],
    )
    .await;
    let participant = sign_in_member(
        &pool,
        &app,
        &workspace,
        "sam",
        "Sam Requester",
        Role::Participant,
        &[],
    )
    .await;

    // Configure an emergency approval window so the implemented emergency change enters pending review.
    let win = send(
        &app,
        Method::PUT,
        &format!("{CHANGES}/settings"),
        Auth::Session(&alice),
        Some(json!({ "emergencyApprovalWindowHours": 24 })),
    )
    .await;
    assert_eq!(win.status, StatusCode::OK, "{}", win.text);

    // 1. Sole approver Alice creates and implements her own Emergency change.
    let emg = send(
        &app,
        Method::POST,
        CHANGES,
        Auth::Session(&alice),
        Some(json!({
            "requestId": "solo-emg-create",
            "title": "Emergency SSO callback hotfix",
            "description": "Restore SAML callback URL after outage.",
            "category": "idp-and-sso-policies",
            "changeType": "emergency",
        })),
    )
    .await;
    assert_eq!(emg.status, StatusCode::CREATED, "{}", emg.text);
    let emg_id = emg.body["change"]["id"].as_str().unwrap().to_owned();

    let implemented = send(
        &app,
        Method::POST,
        &format!("{CHANGES}/{emg_id}/implement"),
        Auth::Session(&alice),
        Some(json!({
            "requestId": "solo-emg-impl",
            "actualAt": (Utc::now() - Duration::hours(1)).to_rfc3339(),
            "outcome": "successful",
            "notes": "Restored SSO sign-in.",
        })),
    )
    .await;
    assert_eq!(implemented.status, StatusCode::OK, "{}", implemented.text);
    assert_eq!(implemented.body["change"]["state"], "implemented");
    assert_eq!(
        implemented.body["change"]["emergencyApprovalStatus"],
        "pending"
    );

    // Self-approval and self-rejection remain refused.
    let self_app = send(
        &app,
        Method::POST,
        &format!("{CHANGES}/{emg_id}/approve"),
        Auth::Session(&alice),
        Some(json!({ "requestId": "solo-emg-self-app" })),
    )
    .await;
    assert_eq!(
        (self_app.status, self_app.error()),
        (StatusCode::FORBIDDEN, "self_approval_not_allowed")
    );
    let self_rej = send(
        &app,
        Method::POST,
        &format!("{CHANGES}/{emg_id}/reject"),
        Auth::Session(&alice),
        Some(json!({ "requestId": "solo-emg-self-rej", "reason": "Self reject" })),
    )
    .await;
    assert_eq!(
        (self_rej.status, self_rej.error()),
        (StatusCode::FORBIDDEN, "self_rejection_not_allowed")
    );

    // Because no other active approver exists in the workspace, Alice can close it without approval
    // instead of deadlocking forever; the record preserves implementedWithoutApproval = true,
    // leaves pending/overdue review state, and records the server-written waiver reason in History
    // beside the closer and their closure note.
    let closed = send(
        &app,
        Method::POST,
        &format!("{CHANGES}/{emg_id}/close"),
        Auth::Session(&alice),
        Some(json!({
            "requestId": "solo-emg-close",
            "note": "Verified stable after hotfix.",
        })),
    )
    .await;
    assert_eq!(closed.status, StatusCode::OK, "{}", closed.text);
    assert_eq!(closed.body["change"]["state"], "closed");
    assert_eq!(closed.body["change"]["implementedWithoutApproval"], true);
    assert!(closed.body["change"]["approvedAt"].is_null());
    assert!(closed.body["change"]["approvedBy"].is_null());
    assert_eq!(
        closed.body["change"]["closureNote"],
        "Verified stable after hotfix."
    );
    assert_eq!(
        closed.body["change"]["emergencyApprovalStatus"],
        "not_applicable"
    );
    assert_eq!(
        closed.body["change"]["checklist"],
        json!([true, false, false, false, true, true])
    );

    let expected_waiver = "Follow-up approval waived: no other active approver existed in the workspace at close time.";
    let emg_detail = send(
        &app,
        Method::GET,
        &format!("{CHANGES}/{emg_id}"),
        Auth::Session(&alice),
        None,
    )
    .await;
    assert_eq!(emg_detail.status, StatusCode::OK, "{}", emg_detail.text);
    let emg_history = emg_detail.body["history"].as_array().unwrap();
    let history_len_after_close = emg_history.len();
    assert_eq!(emg_history[0]["action"], "closed_without_approval");
    assert_eq!(emg_history[0]["actor"]["id"], "alice");
    assert_eq!(
        emg_history[0]["actor"]["displayName"],
        "Alice Sole Operator"
    );
    assert_eq!(emg_history[0]["fromState"], "implemented");
    assert_eq!(emg_history[0]["toState"], "closed");
    assert_eq!(
        emg_history[0]["note"],
        format!("{expected_waiver}\n\nVerified stable after hotfix.")
    );

    // 1b. Leaving the closure note blank STILL records the server-written waiver reason in History
    // without inventing a user closureNote on the change record itself.
    let blank_emg = send(
        &app,
        Method::POST,
        CHANGES,
        Auth::Session(&alice),
        Some(json!({
            "requestId": "solo-emg-blank-create",
            "title": "Emergency NAT rule isolation",
            "description": "Block suspicious egress endpoint.",
            "category": "cloud-console-and-iam",
            "changeType": "emergency",
        })),
    )
    .await;
    assert_eq!(blank_emg.status, StatusCode::CREATED, "{}", blank_emg.text);
    let blank_emg_id = blank_emg.body["change"]["id"].as_str().unwrap().to_owned();
    let blank_impl = send(
        &app,
        Method::POST,
        &format!("{CHANGES}/{blank_emg_id}/implement"),
        Auth::Session(&alice),
        Some(json!({
            "requestId": "solo-emg-blank-impl",
            "actualAt": (Utc::now() - Duration::hours(1)).to_rfc3339(),
            "outcome": "successful",
        })),
    )
    .await;
    assert_eq!(blank_impl.status, StatusCode::OK, "{}", blank_impl.text);
    let blank_closed = send(
        &app,
        Method::POST,
        &format!("{CHANGES}/{blank_emg_id}/close"),
        Auth::Session(&alice),
        Some(json!({ "requestId": "solo-emg-blank-close" })),
    )
    .await;
    assert_eq!(blank_closed.status, StatusCode::OK, "{}", blank_closed.text);
    assert!(blank_closed.body["change"]["closureNote"].is_null());
    let blank_detail = send(
        &app,
        Method::GET,
        &format!("{CHANGES}/{blank_emg_id}"),
        Auth::Session(&alice),
        None,
    )
    .await;
    assert_eq!(blank_detail.status, StatusCode::OK, "{}", blank_detail.text);
    let blank_history = blank_detail.body["history"].as_array().unwrap();
    assert_eq!(blank_history[0]["action"], "closed_without_approval");
    assert_eq!(blank_history[0]["actor"]["id"], "alice");
    assert_eq!(blank_history[0]["fromState"], "implemented");
    assert_eq!(blank_history[0]["toState"], "closed");
    assert_eq!(blank_history[0]["note"], expected_waiver);

    // 1c. A full-length (2000-char) operator closure note fits beside the server-written waiver in History.
    let max_note = "x".repeat(2000);
    let long_emg = send(
        &app,
        Method::POST,
        CHANGES,
        Auth::Session(&alice),
        Some(json!({
            "requestId": "solo-emg-long-create",
            "title": "Emergency WAF rule update",
            "description": "Block abusive API client range.",
            "category": "cloud-console-and-iam",
            "changeType": "emergency",
        })),
    )
    .await;
    assert_eq!(long_emg.status, StatusCode::CREATED, "{}", long_emg.text);
    let long_emg_id = long_emg.body["change"]["id"].as_str().unwrap().to_owned();
    let long_impl = send(
        &app,
        Method::POST,
        &format!("{CHANGES}/{long_emg_id}/implement"),
        Auth::Session(&alice),
        Some(json!({
            "requestId": "solo-emg-long-impl",
            "actualAt": (Utc::now() - Duration::hours(1)).to_rfc3339(),
            "outcome": "successful",
        })),
    )
    .await;
    assert_eq!(long_impl.status, StatusCode::OK, "{}", long_impl.text);
    let long_closed = send(
        &app,
        Method::POST,
        &format!("{CHANGES}/{long_emg_id}/close"),
        Auth::Session(&alice),
        Some(json!({
            "requestId": "solo-emg-long-close",
            "note": max_note,
        })),
    )
    .await;
    assert_eq!(long_closed.status, StatusCode::OK, "{}", long_closed.text);
    let long_detail = send(
        &app,
        Method::GET,
        &format!("{CHANGES}/{long_emg_id}"),
        Auth::Session(&alice),
        None,
    )
    .await;
    assert_eq!(long_detail.status, StatusCode::OK, "{}", long_detail.text);
    let long_history = long_detail.body["history"].as_array().unwrap();
    assert_eq!(long_history[0]["action"], "closed_without_approval");
    assert_eq!(
        long_history[0]["note"],
        format!("{expected_waiver}\n\n{max_note}")
    );

    // 2. Participant-requested Emergency change in the same 1-operator workspace STILL requires
    // Alice's independent approval before closing (Alice != Sam and holds APPROVE).
    let sam_emg = send(
        &app,
        Method::POST,
        CHANGES,
        Auth::Session(&participant),
        Some(json!({
            "requestId": "sam-emg-create",
            "title": "Emergency DNS failover",
            "description": "Switch edge DNS record during region outage.",
            "category": "dns-tls-and-email-auth",
            "changeType": "emergency",
        })),
    )
    .await;
    assert_eq!(sam_emg.status, StatusCode::CREATED, "{}", sam_emg.text);
    let sam_emg_id = sam_emg.body["change"]["id"].as_str().unwrap().to_owned();

    let sam_impl = send(
        &app,
        Method::POST,
        &format!("{CHANGES}/{sam_emg_id}/implement"),
        Auth::Session(&alice),
        Some(json!({
            "requestId": "sam-emg-impl",
            "actualAt": (Utc::now() - Duration::hours(1)).to_rfc3339(),
            "outcome": "successful",
        })),
    )
    .await;
    assert_eq!(sam_impl.status, StatusCode::OK, "{}", sam_impl.text);

    let sam_early_close = send(
        &app,
        Method::POST,
        &format!("{CHANGES}/{sam_emg_id}/close"),
        Auth::Session(&alice),
        Some(json!({ "requestId": "sam-emg-early-close" })),
    )
    .await;
    assert_eq!(
        (sam_early_close.status, sam_early_close.error()),
        (StatusCode::CONFLICT, "emergency_approval_required")
    );

    // 3. Once a second active approver (Bob) joins, Alice's own new unapproved Emergency change
    // cannot bypass independent approval on close, while replaying her earlier close still succeeds.
    let _bob = sign_in_member(
        &pool,
        &app,
        &workspace,
        "bob",
        "Bob Second Approver",
        Role::Operator,
        &UNCHANGED_INTERNAL_MEMBER,
    )
    .await;

    let replay_close = send(
        &app,
        Method::POST,
        &format!("{CHANGES}/{emg_id}/close"),
        Auth::Session(&alice),
        Some(json!({
            "requestId": "solo-emg-close",
            "note": "Verified stable after hotfix.",
        })),
    )
    .await;
    assert_eq!(replay_close.status, StatusCode::OK, "{}", replay_close.text);
    assert_eq!(replay_close.body["change"]["state"], "closed");
    let emg_detail_after_replay = send(
        &app,
        Method::GET,
        &format!("{CHANGES}/{emg_id}"),
        Auth::Session(&alice),
        None,
    )
    .await;
    assert_eq!(
        emg_detail_after_replay.status,
        StatusCode::OK,
        "{}",
        emg_detail_after_replay.text
    );
    assert_eq!(
        emg_detail_after_replay.body["history"]
            .as_array()
            .unwrap()
            .len(),
        history_len_after_close
    );

    let second_emg = send(
        &app,
        Method::POST,
        CHANGES,
        Auth::Session(&alice),
        Some(json!({
            "requestId": "two-op-emg-create",
            "title": "Emergency IAM policy revoke",
            "description": "Revoke leaked role trust policy.",
            "category": "cloud-console-and-iam",
            "changeType": "emergency",
        })),
    )
    .await;
    assert_eq!(
        second_emg.status,
        StatusCode::CREATED,
        "{}",
        second_emg.text
    );
    let second_emg_id = second_emg.body["change"]["id"].as_str().unwrap().to_owned();

    let second_impl = send(
        &app,
        Method::POST,
        &format!("{CHANGES}/{second_emg_id}/implement"),
        Auth::Session(&alice),
        Some(json!({
            "requestId": "two-op-emg-impl",
            "actualAt": (Utc::now() - Duration::hours(1)).to_rfc3339(),
            "outcome": "successful",
        })),
    )
    .await;
    assert_eq!(second_impl.status, StatusCode::OK, "{}", second_impl.text);

    let blocked_close = send(
        &app,
        Method::POST,
        &format!("{CHANGES}/{second_emg_id}/close"),
        Auth::Session(&alice),
        Some(json!({ "requestId": "two-op-emg-close" })),
    )
    .await;
    assert_eq!(
        (blocked_close.status, blocked_close.error()),
        (StatusCode::CONFLICT, "emergency_approval_required")
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn checklist_steps_derive_from_saved_fields_and_implementation_counts_evidence_independently()
{
    let pool = database().await;
    let app = app(&pool);
    let workspace = access::random_token().unwrap();

    let alice = sign_in_member(
        &pool,
        &app,
        &workspace,
        "alice",
        "Alice Operator",
        Role::Operator,
        &UNCHANGED_INTERNAL_MEMBER,
    )
    .await;

    // 1. Omitting checklist with all draft fields filled derives steps 1–3 as true automatically.
    let full = send(
        &app,
        Method::POST,
        CHANGES,
        Auth::Session(&alice),
        Some(json!({
            "requestId": "field-chk-full",
            "title": "Rotate egress firewall rules",
            "description": "Restrict outbound traffic to approved CIDR blocks.",
            "category": "cloud-console-and-iam",
            "changeType": "standard",
            "riskImpactNote": "Brief 5s connection reset on staging egress.",
            "testingNote": "Dry-run validated in staging VPC.",
            "rollbackPlan": "Re-apply snapshot sg-prev-202612.",
            "submit": true,
        })),
    )
    .await;
    assert_eq!(full.status, StatusCode::CREATED, "{}", full.text);
    assert_eq!(
        full.body["change"]["checklist"],
        json!([true, true, true, true, false, false])
    );
    let full_id = full.body["change"]["id"].as_str().unwrap().to_owned();

    // Implementing with 0 linked evidence documents still marks step 5 true and records outcome,
    // while keeping evidenceDocumentCount at 0.
    let impl_no_docs = send(
        &app,
        Method::POST,
        &format!("{CHANGES}/{full_id}/implement"),
        Auth::Session(&alice),
        Some(json!({
            "requestId": "field-chk-full-impl",
            "actualAt": "2026-12-11T22:18:00Z",
            "outcome": "successful",
            "notes": "Applied and verified without attached files.",
            "evidenceDocumentIds": [],
        })),
    )
    .await;
    assert_eq!(impl_no_docs.status, StatusCode::OK, "{}", impl_no_docs.text);
    assert_eq!(impl_no_docs.body["change"]["state"], "implemented");
    assert_eq!(impl_no_docs.body["change"]["outcome"], "successful");
    assert_eq!(impl_no_docs.body["change"]["evidenceDocumentCount"], 0);
    assert_eq!(
        impl_no_docs.body["evidenceDocuments"]
            .as_array()
            .unwrap()
            .len(),
        0
    );
    assert_eq!(
        impl_no_docs.body["change"]["checklist"],
        json!([true, true, true, true, true, false])
    );

    // 2. Partial draft fields: step 3 requires BOTH testingNote and rollbackPlan; editing updates checklist immediately.
    let sparse = send(
        &app,
        Method::POST,
        CHANGES,
        Auth::Session(&alice),
        Some(json!({
            "requestId": "field-chk-sparse",
            "title": "Tighten MFA session lifetime",
            "description": "Reduce admin session timeout to 8 hours.",
            "category": "idp-and-sso-policies",
            "changeType": "standard",
            "testingNote": "Tested in staging IdP.",
        })),
    )
    .await;
    assert_eq!(sparse.status, StatusCode::CREATED, "{}", sparse.text);
    let sparse_id = sparse.body["change"]["id"].as_str().unwrap().to_owned();
    assert_eq!(
        sparse.body["change"]["checklist"],
        json!([true, false, false, false, false, false])
    );

    let updated = send(
        &app,
        Method::PUT,
        &format!("{CHANGES}/{sparse_id}"),
        Auth::Session(&alice),
        Some(json!({
            "title": "Tighten MFA session lifetime",
            "description": "Reduce admin session timeout to 8 hours.",
            "category": "idp-and-sso-policies",
            "changeType": "standard",
            "riskImpactNote": "Active operator sessions re-authenticate after 8h.",
            "testingNote": "Tested in staging IdP.",
            "rollbackPlan": "Restore 24h session timeout policy.",
        })),
    )
    .await;
    assert_eq!(updated.status, StatusCode::OK, "{}", updated.text);
    assert_eq!(
        updated.body["change"]["checklist"],
        json!([true, true, true, false, false, false])
    );

    // Implementing with 2 linked evidence documents reports both evidenceDocumentCount == 2 and step 5 true.
    let doc1 = seed_evidence_document(
        &pool,
        &workspace,
        "alice",
        "field-chk-doc-1",
        "Before screenshot",
        "before.png",
    )
    .await;
    let doc2 = seed_evidence_document(
        &pool,
        &workspace,
        "alice",
        "field-chk-doc-2",
        "After screenshot",
        "after.png",
    )
    .await;
    let impl_with_docs = send(
        &app,
        Method::POST,
        &format!("{CHANGES}/{sparse_id}/implement"),
        Auth::Session(&alice),
        Some(json!({
            "requestId": "field-chk-sparse-impl",
            "actualAt": "2026-12-11T22:25:00Z",
            "outcome": "successful",
            "evidenceDocumentIds": [doc1, doc2],
        })),
    )
    .await;
    assert_eq!(
        impl_with_docs.status,
        StatusCode::OK,
        "{}",
        impl_with_docs.text
    );
    assert_eq!(impl_with_docs.body["change"]["evidenceDocumentCount"], 2);
    assert_eq!(
        impl_with_docs.body["evidenceDocuments"]
            .as_array()
            .unwrap()
            .len(),
        2
    );
    assert_eq!(
        impl_with_docs.body["change"]["checklist"],
        json!([true, true, true, true, true, false])
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn checklist_step_one_requires_affected_system_only_when_workspace_has_in_scope_systems() {
    let pool = database().await;
    let app = app(&pool);
    let workspace = access::random_token().unwrap();

    let alice = sign_in_member(
        &pool,
        &app,
        &workspace,
        "alice",
        "Alice Operator",
        Role::Operator,
        &UNCHANGED_INTERNAL_MEMBER,
    )
    .await;

    // 1. Workspace with NO in-scope systems: System field is disabled, so title + description
    // complete step 1 without a target system, while an empty description keeps step 1 false.
    let no_sys = send(
        &app,
        Method::POST,
        CHANGES,
        Auth::Session(&alice),
        Some(json!({
            "requestId": "step1-no-scope-filled",
            "title": "Rotate edge TLS key",
            "description": "Replace expiring wildcard certificate.",
            "category": "dns-tls-and-email-auth",
            "changeType": "normal",
        })),
    )
    .await;
    assert_eq!(no_sys.status, StatusCode::CREATED, "{}", no_sys.text);
    let no_sys_id = no_sys.body["change"]["id"].as_str().unwrap().to_owned();
    assert_eq!(
        no_sys.body["change"]["checklist"],
        json!([true, false, false, false, false, false])
    );

    let no_desc = send(
        &app,
        Method::POST,
        CHANGES,
        Auth::Session(&alice),
        Some(json!({
            "requestId": "step1-no-scope-empty-desc",
            "title": "Draft without description",
            "description": "",
            "category": "dns-tls-and-email-auth",
            "changeType": "normal",
        })),
    )
    .await;
    assert_eq!(no_desc.status, StatusCode::CREATED, "{}", no_desc.text);
    assert_eq!(
        no_desc.body["change"]["checklist"],
        json!([false, false, false, false, false, false])
    );

    // 2. Once an in-scope system exists in Program scope, step 1 requires system_scope_entry_id.
    let scope_created = send(
        &app,
        Method::POST,
        "/api/program/scope",
        Auth::Session(&alice),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "alice",
            "requestId": "step1-scope-1",
            "kind": "system",
            "name": "Production Edge CDN",
            "description": "Public edge network",
            "inScopeFrom": "2026-01-01",
        })),
    )
    .await;
    assert_eq!(
        scope_created.status,
        StatusCode::CREATED,
        "{}",
        scope_created.text
    );
    let system_id = scope_created.body["entry"]["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let period_id = scope_created.body["entry"]["latestPeriodId"]
        .as_str()
        .unwrap()
        .to_owned();

    // Existing change without target system now reports step 1 as false in both detail and list.
    let detail_missing_sys = send(
        &app,
        Method::GET,
        &format!("{CHANGES}/{no_sys_id}"),
        Auth::Session(&alice),
        None,
    )
    .await;
    assert_eq!(
        detail_missing_sys.status,
        StatusCode::OK,
        "{}",
        detail_missing_sys.text
    );
    assert_eq!(
        detail_missing_sys.body["change"]["checklist"],
        json!([false, false, false, false, false, false])
    );

    let list_with_scope = send(&app, Method::GET, CHANGES, Auth::Session(&alice), None).await;
    assert_eq!(
        list_with_scope.status,
        StatusCode::OK,
        "{}",
        list_with_scope.text
    );
    let listed_no_sys = list_with_scope.body["changes"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["id"] == no_sys_id)
        .unwrap();
    assert_eq!(
        listed_no_sys["checklist"],
        json!([false, false, false, false, false, false])
    );

    // New change with title + description + target system completes step 1; empty description does not.
    let with_sys = send(
        &app,
        Method::POST,
        CHANGES,
        Auth::Session(&alice),
        Some(json!({
            "requestId": "step1-with-sys",
            "title": "Update CDN cipher list",
            "description": "Disable legacy TLS 1.1 ciphers.",
            "systemScopeEntryId": system_id,
            "category": "dns-tls-and-email-auth",
            "changeType": "normal",
        })),
    )
    .await;
    assert_eq!(with_sys.status, StatusCode::CREATED, "{}", with_sys.text);
    assert_eq!(
        with_sys.body["change"]["checklist"],
        json!([true, false, false, false, false, false])
    );

    let sys_no_desc = send(
        &app,
        Method::POST,
        CHANGES,
        Auth::Session(&alice),
        Some(json!({
            "requestId": "step1-sys-empty-desc",
            "title": "System recorded but no description",
            "description": "",
            "systemScopeEntryId": system_id,
            "category": "dns-tls-and-email-auth",
            "changeType": "normal",
        })),
    )
    .await;
    assert_eq!(
        sys_no_desc.status,
        StatusCode::CREATED,
        "{}",
        sys_no_desc.text
    );
    assert_eq!(
        sys_no_desc.body["change"]["checklist"],
        json!([false, false, false, false, false, false])
    );

    // Updating the earlier draft to record the affected system marks step 1 complete.
    let assigned = send(
        &app,
        Method::PUT,
        &format!("{CHANGES}/{no_sys_id}"),
        Auth::Session(&alice),
        Some(json!({
            "title": "Rotate edge TLS key",
            "description": "Replace expiring wildcard certificate.",
            "systemScopeEntryId": system_id,
            "category": "dns-tls-and-email-auth",
            "changeType": "normal",
        })),
    )
    .await;
    assert_eq!(assigned.status, StatusCode::OK, "{}", assigned.text);
    assert_eq!(
        assigned.body["change"]["checklist"],
        json!([true, false, false, false, false, false])
    );

    // 3. Create one more change without a system while the system is in scope (step 1 false), then
    // retire that only scope entry so the workspace has zero in-scope systems again -> step 1 true.
    let pending_sys = send(
        &app,
        Method::POST,
        CHANGES,
        Auth::Session(&alice),
        Some(json!({
            "requestId": "step1-before-retire",
            "title": "Update WAF rate limit",
            "description": "Throttle burst API traffic.",
            "category": "cloud-console-and-iam",
            "changeType": "normal",
        })),
    )
    .await;
    assert_eq!(
        pending_sys.status,
        StatusCode::CREATED,
        "{}",
        pending_sys.text
    );
    let pending_sys_id = pending_sys.body["change"]["id"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_eq!(
        pending_sys.body["change"]["checklist"],
        json!([false, false, false, false, false, false])
    );

    let retired = send(
        &app,
        Method::POST,
        &format!("/api/program/scope/{system_id}/retirement"),
        Auth::Session(&alice),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "alice",
            "requestId": "step1-scope-retire",
            "periodId": period_id,
            "retiredOn": "2026-07-01",
            "reason": "Decommissioned edge CDN",
        })),
    )
    .await;
    assert_eq!(retired.status, StatusCode::CREATED, "{}", retired.text);

    let systems_after_retire = send(
        &app,
        Method::GET,
        &format!("{CHANGES}/systems"),
        Auth::Session(&alice),
        None,
    )
    .await;
    assert_eq!(
        systems_after_retire.status,
        StatusCode::OK,
        "{}",
        systems_after_retire.text
    );
    assert_eq!(systems_after_retire.body["systems"], json!([]));

    let detail_after_retire = send(
        &app,
        Method::GET,
        &format!("{CHANGES}/{pending_sys_id}"),
        Auth::Session(&alice),
        None,
    )
    .await;
    assert_eq!(
        detail_after_retire.status,
        StatusCode::OK,
        "{}",
        detail_after_retire.text
    );
    assert_eq!(
        detail_after_retire.body["change"]["checklist"],
        json!([true, false, false, false, false, false])
    );
}
