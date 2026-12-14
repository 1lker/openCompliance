use open_compliance_core::canonical_json::hex_lower;
use std::{collections::BTreeMap, fs, io::Cursor, os::unix::fs::PermissionsExt};

use axum::http::{HeaderMap, Method};
use sha2::{Digest, Sha256};

use super::*;
use crate::{
    capabilities::Preset,
    evidence_store::EvidenceStore,
    handoff_package::{
        format::{HANDOFF_FILE, MANIFEST_FILE},
        package::document_path,
        test_support::files,
        verify::verify,
    },
};

const EVIDENCE_PDF: &[u8] = b"%PDF-1.7 synthetic follow-up attachment";
const REDACTED_PDF: &[u8] = b"%PDF-1.7 synthetic redacted attachment";
const PINNED_PDF: &[u8] = b"%PDF-1.7 synthetic pinned document";
const SECOND_PDF: &[u8] = b"%PDF-1.7 synthetic class redacted attachment";
const SECOND_REDACTED_PDF: &[u8] = b"%PDF-1.7 synthetic class redacted copy";

fn sha256_prefixed(bytes: &[u8]) -> String {
    format!("sha256:{}", hex_lower(Sha256::digest(bytes)))
}

async fn raw_response(
    app: &Router,
    method: Method,
    path: &str,
    cookie: &str,
    content_type: Option<&str>,
    body: Vec<u8>,
) -> (StatusCode, HeaderMap, Vec<u8>) {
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

async fn raw_request(
    app: &Router,
    method: Method,
    path: &str,
    cookie: &str,
    content_type: Option<&str>,
    body: Vec<u8>,
) -> (StatusCode, Vec<u8>) {
    let (status, _, bytes) = raw_response(app, method, path, cookie, content_type, body).await;
    (status, bytes)
}

async fn create_control(app: &Router, workspace: &str, operator: &str, req_id: &str) -> String {
    let (status, created) = call(
        app,
        "/api/controls",
        operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": req_id,
            "title": "Change Management",
            "scope": "Production",
            "objective": "Approve changes prior to deploy.",
            "ownerMemberId": "operator",
            "applicability": "applicable",
            "nextReviewOn": "2027-01-01",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    created["control"]["id"].as_str().unwrap().to_owned()
}

async fn pin_doc_to_control(
    app: &Router,
    workspace: &str,
    operator: &str,
    control: &str,
    doc_id: &str,
    expected_revision: i32,
    req_id: &str,
) -> String {
    let (status, pinned) = call(
        app,
        &format!("/api/controls/{control}/document-pins"),
        operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": req_id,
            "expectedRevision": expected_revision,
            "documentId": doc_id,
            "version": 1,
            "evidenceOn": "2026-01-12",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{pinned}");
    pinned["pin"]["id"].as_str().unwrap().to_owned()
}

async fn upload_doc_redaction(
    app: &Router,
    workspace: &str,
    operator: &str,
    doc_id: &str,
    req_id: &str,
    file_name: &str,
    bytes: &[u8],
) -> i64 {
    let uri = format!(
        "/api/documents/{doc_id}/versions/1/redactions?workspaceId={workspace}\
         &memberId=operator&requestId={req_id}&fileName={file_name}\
         &sha256={}&redactedFields=email&reason=Mask%20email",
        sha256_prefixed(bytes)
    );
    let (status, raw) = raw_request(
        app,
        Method::POST,
        &uri,
        operator,
        Some("application/pdf"),
        bytes.to_vec(),
    )
    .await;
    let resp: Value = serde_json::from_slice(&raw).unwrap();
    assert_eq!(status, StatusCode::CREATED, "{resp}");
    resp["redaction"]["id"]
        .as_str()
        .unwrap()
        .parse::<i64>()
        .unwrap()
}

async fn put_json(app: &Router, path: &str, cookie: &str, body: Value) -> (StatusCode, Value) {
    let (status, bytes) = raw_request(
        app,
        Method::PUT,
        path,
        cookie,
        Some("application/json"),
        body.to_string().into_bytes(),
    )
    .await;
    (status, serde_json::from_slice(&bytes).unwrap())
}

async fn upload_doc(
    app: &Router,
    workspace: &str,
    operator: &str,
    name: &str,
    bytes: &[u8],
) -> String {
    let (status, body) = raw_request(
        app,
        Method::POST,
        &format!(
            "/api/documents?workspaceId={workspace}&memberId=operator&requestId=upload-{name}&title={name}\
             &classification=confidential&ownerMemberId=operator&fileName={name}.pdf&sha256={}",
            sha256_prefixed(bytes)
        ),
        operator,
        Some("application/pdf"),
        bytes.to_vec(),
    )
    .await;
    let uploaded: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(status, StatusCode::CREATED, "{uploaded}");
    uploaded["document"]["id"].as_str().unwrap().to_owned()
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn operator_check_review_surfaces_engagement_disposition_and_follow_ups() {
    let pool = crate::test_support::connect_and_migrate_env(
        "OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL",
    )
    .await;
    let workspace = access::random_token().unwrap();
    let state = AppState {
        pool: pool.clone(),
        evidence_store: None,
        access: AccessPolicy::new(ORIGIN, false, false).unwrap(),
        oidc: None,
        github: None,
    };
    let app = crate::handoff_package::signed_app(state, Path::new("unused"));
    let operator = sign_in(&app, &pool, &workspace, "operator", Role::Operator, None).await;
    let reviewer = sign_in(&app, &pool, &workspace, "auditor", Role::Reviewer, None).await;

    sqlx::query(
        "INSERT INTO checks (workspace_id, id, title, description, repository, checked_at, status, rule)
         VALUES ($1, 'chk-1', 'Production change approval', 'Fixture', 'org/repo', '2026-01-12T00:00:00Z', 'failed', 'Fixture')",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();
    let legacy = sign_in(
        &app,
        &pool,
        &workspace,
        "legacy",
        Role::Reviewer,
        Some("chk-1"),
    )
    .await;
    let check_sel = check_selection(&app, &operator, "chk-1").await;

    let (status, created) = call(
        &app,
        ENGAGEMENTS,
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "create-eng-1",
            "title": "Q1 Change Review",
            "periodFrom": "2026-01-01",
            "periodUntil": "2026-02-01",
            "accessStartsOn": "2026-01-01",
            "accessEndsOn": "2999-12-31",
            "reviewerMemberId": "auditor",
            "selections": [check_sel],
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let eng_id = created["id"].as_str().unwrap().to_owned();
    let (status, released) = call(
        &app,
        &format!("{ENGAGEMENTS}/{eng_id}/release"),
        &operator,
        Some(json!({ "workspaceId": workspace, "memberId": "operator" })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{released}");

    // Reviewer sees status, repository, and checkedAt on pinned check selection.
    let (status, rev_detail) =
        call(&app, &format!("{ENGAGEMENTS}/{eng_id}"), &reviewer, None).await;
    assert_eq!(status, StatusCode::OK, "{rev_detail}");
    let sel0 = &rev_detail["selections"][0];
    assert_eq!(sel0["kind"], "check");
    assert_eq!(sel0["status"], "failed");
    assert_eq!(sel0["repository"], "org/repo");
    assert!(sel0["checkedAt"].is_string(), "{sel0}");

    // Reviewer records an exception_noted disposition and opens a follow-up.
    let (status, disp) = call(
        &app,
        &format!("{ENGAGEMENTS}/{eng_id}/feedback"),
        &reviewer,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "auditor",
            "requestId": "disp-1",
            "action": "disposition",
            "selection": check_sel,
            "disposition": "exception_noted",
            "rationale": "Missing second approval on hotfix commit.",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{disp}");

    let (status, fu) = call(
        &app,
        &format!("{ENGAGEMENTS}/{eng_id}/feedback"),
        &reviewer,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "auditor",
            "requestId": "fu-1",
            "action": "follow_up",
            "selection": check_sel,
            "prompt": "Who signed off on the emergency hotfix?",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{fu}");
    let fu_id = fu["id"].as_str().unwrap().to_owned();

    // Operator check review surfaces the engagement disposition and open follow-up.
    let (status, op_review) = call(&app, "/api/checks/chk-1/review", &operator, None).await;
    assert_eq!(status, StatusCode::OK, "{op_review}");
    let eng_reviews = op_review["engagementReviews"].as_array().unwrap();
    assert_eq!(eng_reviews.len(), 1, "{op_review}");
    assert_eq!(eng_reviews[0]["engagementId"], eng_id);
    assert_eq!(eng_reviews[0]["engagementTitle"], "Q1 Change Review");
    assert_eq!(eng_reviews[0]["matchesCurrentRevision"], true);
    assert_eq!(
        eng_reviews[0]["disposition"]["disposition"],
        "exception_noted"
    );
    assert_eq!(
        eng_reviews[0]["disposition"]["rationale"],
        "Missing second approval on hotfix commit."
    );
    assert_eq!(eng_reviews[0]["followUps"][0]["id"], fu_id);
    assert_eq!(
        eng_reviews[0]["followUps"][0]["turnState"],
        "waiting_on_operator"
    );
    assert_eq!(eng_reviews[0]["followUps"][0]["responseCount"], 0);

    // Legacy review_grants reviewer does NOT see engagementReviews from other engagements.
    let (status, legacy_review) = call(&app, "/api/checks/chk-1/review", &legacy, None).await;
    assert_eq!(status, StatusCode::OK, "{legacy_review}");
    assert!(
        legacy_review.get("engagementReviews").is_none(),
        "{legacy_review}"
    );

    // Operator replies -> status in check review moves to "responded".
    let (status, reply) = call(
        &app,
        &format!("{ENGAGEMENTS}/{eng_id}/feedback"),
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "resp-1",
            "action": "response",
            "followUpId": fu_id,
            "note": "Approved in incident ticket INC-42.",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{reply}");
    let (_, op_review_after_reply) = call(&app, "/api/checks/chk-1/review", &operator, None).await;
    assert_eq!(
        op_review_after_reply["engagementReviews"][0]["followUps"][0]["turnState"],
        "waiting_on_reviewer"
    );
    assert_eq!(
        op_review_after_reply["engagementReviews"][0]["followUps"][0]["responseCount"],
        1
    );

    // Reviewer resolves -> status moves to "resolved".
    let (status, _) = call(
        &app,
        &format!("{ENGAGEMENTS}/{eng_id}/feedback"),
        &reviewer,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "auditor",
            "requestId": "res-1",
            "action": "resolution",
            "followUpId": fu_id,
            "note": "Verified incident sign-off.",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let (_, op_review_resolved) = call(&app, "/api/checks/chk-1/review", &operator, None).await;
    assert_eq!(
        op_review_resolved["engagementReviews"][0]["followUps"][0]["turnState"],
        "resolved"
    );

    // Withdrawing the check removes it from engagementReviews and strips status/repository/checkedAt for reviewer.
    let digest = check_sel["evidenceRevisionDigest"].as_str().unwrap();
    let (status, _) = call(
        &app,
        &format!("{ENGAGEMENTS}/{eng_id}/checks/chk-1/revisions/{digest}/withdraw"),
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "withdraw-1",
            "reason": "Selected wrong revision.",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let (_, op_review_withdrawn) = call(&app, "/api/checks/chk-1/review", &operator, None).await;
    assert!(
        op_review_withdrawn.get("engagementReviews").is_none(),
        "{op_review_withdrawn}"
    );
    let (_, rev_detail_withdrawn) =
        call(&app, &format!("{ENGAGEMENTS}/{eng_id}"), &reviewer, None).await;
    let withdrawn_sel = &rev_detail_withdrawn["selections"][0];
    assert_eq!(withdrawn_sel["title"], "[Withdrawn]");
    assert!(withdrawn_sel.get("status").is_none(), "{withdrawn_sel}");
    assert!(withdrawn_sel.get("repository").is_none(), "{withdrawn_sel}");
    assert!(withdrawn_sel.get("checkedAt").is_none(), "{withdrawn_sel}");
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn follow_up_turn_state_and_response_attachments_enforce_scope_and_redaction() {
    let pool = crate::test_support::connect_and_migrate_env(
        "OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL",
    )
    .await;
    let root = tempfile::tempdir().unwrap();
    fs::set_permissions(root.path(), fs::Permissions::from_mode(0o700)).unwrap();
    let store = EvidenceStore::open(root.path().to_path_buf()).unwrap();
    let workspace = access::random_token().unwrap();
    let other_workspace = access::random_token().unwrap();
    let state = AppState {
        pool: pool.clone(),
        evidence_store: Some(store),
        access: AccessPolicy::new(ORIGIN, false, false).unwrap(),
        oidc: None,
        github: None,
    };
    let app = crate::handoff_package::signed_app(state, Path::new("unused"));
    let operator = sign_in(&app, &pool, &workspace, "operator", Role::Operator, None).await;
    let reviewer = sign_in(&app, &pool, &workspace, "auditor", Role::Reviewer, None).await;
    let tester = sign_in(&app, &pool, &workspace, "tester", Role::Tester, None).await;
    let foreign = sign_in(
        &app,
        &pool,
        &other_workspace,
        "operator",
        Role::Operator,
        None,
    )
    .await;

    sqlx::query(
        "INSERT INTO checks (workspace_id, id, title, description, repository, checked_at, status, rule)
         VALUES ($1, 'chk-att', 'Branch protection', 'Fixture', 'org/repo', '2026-01-12T00:00:00Z', 'failed', 'Fixture')",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();
    let check_sel = check_selection(&app, &operator, "chk-att").await;
    let doc_id = upload_doc(&app, &workspace, &operator, "approval-proof", EVIDENCE_PDF).await;
    let foreign_doc_id = upload_doc(
        &app,
        &other_workspace,
        &foreign,
        "foreign-proof",
        EVIDENCE_PDF,
    )
    .await;

    let (status, created) = call(
        &app,
        ENGAGEMENTS,
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "create-eng-att",
            "title": "Attachment Test Engagement",
            "periodFrom": "2026-01-01",
            "periodUntil": "2026-02-01",
            "accessStartsOn": "2026-01-01",
            "accessEndsOn": "2999-12-31",
            "reviewerMemberId": "auditor",
            "selections": [check_sel],
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let eng_id = created["id"].as_str().unwrap().to_owned();
    let (status, released) = call(
        &app,
        &format!("{ENGAGEMENTS}/{eng_id}/release"),
        &operator,
        Some(json!({ "workspaceId": workspace, "memberId": "operator" })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{released}");

    // Reviewer opens follow-up.
    let (status, fu) = call(
        &app,
        &format!("{ENGAGEMENTS}/{eng_id}/feedback"),
        &reviewer,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "auditor",
            "requestId": "fu-att",
            "action": "follow_up",
            "selection": check_sel,
            "prompt": "Attach the signed change approval.",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{fu}");
    let fu_id = fu["id"].as_str().unwrap().to_owned();

    // Initial state: waiting_on_operator.
    let (_, ledger1) = call(
        &app,
        &format!("{ENGAGEMENTS}/{eng_id}/feedback"),
        &operator,
        None,
    )
    .await;
    assert_eq!(ledger1["followUpStates"][&fu_id], "waiting_on_operator");
    let (_, thread1) = call(
        &app,
        &format!("{ENGAGEMENTS}/{eng_id}/feedback/{fu_id}"),
        &operator,
        None,
    )
    .await;
    assert_eq!(thread1["answered"], false);
    assert_eq!(thread1["turnState"], "waiting_on_operator");
    let (_, detail1) = call(&app, &format!("{ENGAGEMENTS}/{eng_id}"), &operator, None).await;
    assert_eq!(detail1["engagement"]["openFollowUps"], 1);
    assert_eq!(detail1["engagement"]["answeredFollowUps"], 0);

    // Invalid source reference is rejected with 400 invalid_source_reference.
    let (status, bad_ref) = call(
        &app,
        &format!("{ENGAGEMENTS}/{eng_id}/feedback"),
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "bad-ref",
            "action": "response",
            "followUpId": fu_id,
            "note": "Attempt bad link",
            "sourceReference": "javascript:alert(1)",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{bad_ref}");
    assert_eq!(bad_ref["error"], "invalid_source_reference");

    // Cross-workspace document attachment is refused with 404.
    let (status, bad_doc) = call(
        &app,
        &format!("{ENGAGEMENTS}/{eng_id}/feedback"),
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "bad-doc",
            "action": "response",
            "followUpId": fu_id,
            "note": "Attempt foreign doc",
            "attachment": { "documentId": foreign_doc_id, "version": 1 },
        })),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{bad_doc}");

    // Operator responds with valid HTTPS reference and workspace evidence document attachment.
    let (status, resp) = call(
        &app,
        &format!("{ENGAGEMENTS}/{eng_id}/feedback"),
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "good-resp",
            "action": "response",
            "followUpId": fu_id,
            "note": "Attached signed approval record.",
            "sourceReference": "https://example.test/tickets/CHG-102",
            "attachment": { "documentId": doc_id, "version": 1 },
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{resp}");
    let resp_id = resp["id"].as_str().unwrap().to_owned();
    assert_eq!(
        resp["sourceReference"],
        "https://example.test/tickets/CHG-102"
    );
    assert_eq!(resp["attachment"]["documentId"], doc_id);
    assert_eq!(resp["attachment"]["version"], 1);
    assert_eq!(resp["attachment"]["fileName"], "approval-proof.pdf");

    // Turn state advances to waiting_on_reviewer for both operator and reviewer.
    for cookie in [&operator, &reviewer] {
        let (_, ledger) = call(
            &app,
            &format!("{ENGAGEMENTS}/{eng_id}/feedback"),
            cookie,
            None,
        )
        .await;
        assert_eq!(ledger["followUpStates"][&fu_id], "waiting_on_reviewer");
        let (_, thread) = call(
            &app,
            &format!("{ENGAGEMENTS}/{eng_id}/feedback/{fu_id}"),
            cookie,
            None,
        )
        .await;
        assert_eq!(thread["answered"], true);
        assert_eq!(thread["turnState"], "waiting_on_reviewer");
        let (_, detail) = call(&app, &format!("{ENGAGEMENTS}/{eng_id}"), cookie, None).await;
        assert_eq!(detail["engagement"]["openFollowUps"], 1);
        assert_eq!(detail["engagement"]["answeredFollowUps"], 1);
    }

    // Both operator and reviewer can download the attachment bytes; tester gets 403, foreign gets 404.
    let att_path = format!("{ENGAGEMENTS}/{eng_id}/feedback/{resp_id}/attachment");
    for cookie in [&operator, &reviewer] {
        let (status, bytes) =
            raw_request(&app, Method::GET, &att_path, cookie, None, Vec::new()).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(bytes, EVIDENCE_PDF);
    }
    let (status, _) = raw_request(&app, Method::GET, &att_path, &tester, None, Vec::new()).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, _) = raw_request(&app, Method::GET, &att_path, &foreign, None, Vec::new()).await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    // Restricting document_versions without a redaction masks attachment metadata and blocks reviewer download.
    let (status, restricted) = put_json(
        &app,
        &format!("{ENGAGEMENTS}/{eng_id}/export-restrictions"),
        &operator,
        json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "restrictedExportClasses": ["document_versions"],
            "reason": "Require redacted copies for documents.",
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{restricted}");

    let (_, restricted_thread) = call(
        &app,
        &format!("{ENGAGEMENTS}/{eng_id}/feedback/{fu_id}"),
        &reviewer,
        None,
    )
    .await;
    let att_meta = &restricted_thread["entries"][0]["attachment"];
    assert_eq!(att_meta["redactionMissing"], true, "{att_meta}");
    assert_eq!(att_meta["fileName"], "", "{att_meta}");
    let (status, denied_bytes) =
        raw_request(&app, Method::GET, &att_path, &reviewer, None, Vec::new()).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let denied: Value = serde_json::from_slice(&denied_bytes).unwrap();
    assert_eq!(denied["error"], "unredacted_export_restricted");

    // Revoking the auditor's only engagement ends their session (401) and cuts off download access.
    let (status, _) = call(
        &app,
        &format!("{ENGAGEMENTS}/{eng_id}/revoke"),
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "revoke-att",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, _) = raw_request(&app, Method::GET, &att_path, &reviewer, None, Vec::new()).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn engagement_list_filters_by_search_and_state_and_reports_progress() {
    let pool = crate::test_support::connect_and_migrate_env(
        "OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL",
    )
    .await;
    let workspace = access::random_token().unwrap();
    let state = AppState {
        pool: pool.clone(),
        evidence_store: None,
        access: AccessPolicy::new(ORIGIN, false, false).unwrap(),
        oidc: None,
        github: None,
    };
    let app = crate::handoff_package::signed_app(state, Path::new("unused"));
    let operator = sign_in(&app, &pool, &workspace, "operator", Role::Operator, None).await;
    let reviewer = sign_in(&app, &pool, &workspace, "auditor", Role::Reviewer, None).await;

    sqlx::query(
        "INSERT INTO checks (workspace_id, id, title, description, repository, checked_at, status, rule)
         VALUES ($1, 'chk-list', 'Access review', 'Fixture', 'org/repo', '2026-01-12T00:00:00Z', 'failed', 'Fixture')",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();
    let check_sel = check_selection(&app, &operator, "chk-list").await;

    // 1. Draft engagement (no reviewer / not released).
    let (status, draft) = call(
        &app,
        ENGAGEMENTS,
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "eng-draft",
            "title": "SOC 2 Type II — North",
            "periodFrom": "2026-01-01",
            "periodUntil": "2026-02-01",
            "accessStartsOn": "2026-01-01",
            "accessEndsOn": "2999-12-31",
            "selections": [check_sel],
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{draft}");
    let draft_id = draft["id"].as_str().unwrap().to_owned();

    // 2. Released & in-review engagement with a flagged disposition + answered follow-up.
    let (status, active) = call(
        &app,
        ENGAGEMENTS,
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "eng-active",
            "title": "ISO 27001 Surveillance — South",
            "periodFrom": "2026-01-01",
            "periodUntil": "2026-02-01",
            "accessStartsOn": "2026-01-01",
            "accessEndsOn": "2999-12-31",
            "reviewerMemberId": "auditor",
            "selections": [check_sel],
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{active}");
    let active_id = active["id"].as_str().unwrap().to_owned();
    let (status, released) = call(
        &app,
        &format!("{ENGAGEMENTS}/{active_id}/release"),
        &operator,
        Some(json!({ "workspaceId": workspace, "memberId": "operator" })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{released}");

    let (status, _) = call(
        &app,
        &format!("{ENGAGEMENTS}/{active_id}/feedback"),
        &reviewer,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "auditor",
            "requestId": "list-disp",
            "action": "disposition",
            "selection": check_sel,
            "disposition": "follow_up_requested",
            "rationale": "Need access log export.",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let (status, fu) = call(
        &app,
        &format!("{ENGAGEMENTS}/{active_id}/feedback"),
        &reviewer,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "auditor",
            "requestId": "list-fu",
            "action": "follow_up",
            "selection": check_sel,
            "prompt": "Please share the Q1 access log.",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let fu_id = fu["id"].as_str().unwrap().to_owned();
    let (status, _) = call(
        &app,
        &format!("{ENGAGEMENTS}/{active_id}/feedback"),
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "list-resp",
            "action": "response",
            "followUpId": fu_id,
            "note": "Shared in ticket.",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);

    // Search filter matches title case-insensitively and escapes literal '%'.
    let (status, by_q) = call(
        &app,
        &format!("{ENGAGEMENTS}?q=surveillance"),
        &operator,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{by_q}");
    let items = by_q["engagements"].as_array().unwrap();
    assert_eq!(items.len(), 1, "{by_q}");
    assert_eq!(items[0]["id"], active_id);
    assert_eq!(items[0]["flaggedItems"], 1);
    assert_eq!(items[0]["openFollowUps"], 1);
    assert_eq!(items[0]["answeredFollowUps"], 1);

    let (status, pct) = call(&app, &format!("{ENGAGEMENTS}?q=%25"), &operator, None).await;
    assert_eq!(status, StatusCode::OK, "{pct}");
    assert_eq!(pct["engagements"].as_array().unwrap().len(), 0, "{pct}");

    // State filter isolates draft vs in_review.
    let (status, drafts) = call(&app, &format!("{ENGAGEMENTS}?state=draft"), &operator, None).await;
    assert_eq!(status, StatusCode::OK, "{drafts}");
    let draft_items = drafts["engagements"].as_array().unwrap();
    assert_eq!(draft_items.len(), 1, "{drafts}");
    assert_eq!(draft_items[0]["id"], draft_id);

    let (status, in_review) = call(
        &app,
        &format!("{ENGAGEMENTS}?state=in_review"),
        &operator,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{in_review}");
    let review_items = in_review["engagements"].as_array().unwrap();
    assert_eq!(review_items.len(), 1, "{in_review}");
    assert_eq!(review_items[0]["id"], active_id);

    // Invalid state is rejected with 400.
    let (status, _) = call(&app, &format!("{ENGAGEMENTS}?state=bogus"), &operator, None).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // 3. A revoked engagement is closed: the Open and Closed lists and their counts split on it.
    let (status, ended) = call(
        &app,
        ENGAGEMENTS,
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "eng-ended",
            "title": "SOC 2 Type I — West",
            "periodFrom": "2026-01-01",
            "periodUntil": "2026-02-01",
            "accessStartsOn": "2026-01-01",
            "accessEndsOn": "2999-12-31",
            "selections": [check_sel],
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{ended}");
    let ended_id = ended["id"].as_str().unwrap().to_owned();
    let (status, revoked) = call(
        &app,
        &format!("{ENGAGEMENTS}/{ended_id}/revoke"),
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "revoke-ended",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{revoked}");

    let ids = |page: &Value| -> Vec<String> {
        page["engagements"]
            .as_array()
            .unwrap()
            .iter()
            .map(|item| item["id"].as_str().unwrap().to_owned())
            .collect()
    };
    let (status, all) = call(&app, ENGAGEMENTS, &operator, None).await;
    assert_eq!(status, StatusCode::OK, "{all}");
    assert_eq!(all["engagements"].as_array().unwrap().len(), 3, "{all}");
    assert_eq!(all["counts"], json!({ "open": 2, "closed": 1 }), "{all}");

    let (status, open) = call(&app, &format!("{ENGAGEMENTS}?list=open"), &operator, None).await;
    assert_eq!(status, StatusCode::OK, "{open}");
    let mut open_ids = ids(&open);
    open_ids.sort();
    let mut expected = vec![draft_id.clone(), active_id.clone()];
    expected.sort();
    assert_eq!(open_ids, expected, "{open}");

    let (status, closed) = call(&app, &format!("{ENGAGEMENTS}?list=closed"), &operator, None).await;
    assert_eq!(status, StatusCode::OK, "{closed}");
    assert_eq!(ids(&closed), vec![ended_id.clone()], "{closed}");
    assert_eq!(
        closed["engagements"][0]["state"], "access_ended",
        "{closed}"
    );

    // The search narrows both counts; a status narrows only the count of the list it belongs to.
    let (status, south) = call(
        &app,
        &format!("{ENGAGEMENTS}?list=open&q=south"),
        &operator,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{south}");
    assert_eq!(
        south["counts"],
        json!({ "open": 1, "closed": 0 }),
        "{south}"
    );
    let (status, drafts) = call(
        &app,
        &format!("{ENGAGEMENTS}?list=open&state=draft"),
        &operator,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{drafts}");
    assert_eq!(ids(&drafts), vec![draft_id.clone()], "{drafts}");
    assert_eq!(
        drafts["counts"],
        json!({ "open": 1, "closed": 1 }),
        "{drafts}"
    );

    // A status of the other list is refused, and so is an unknown list.
    let (status, _) = call(
        &app,
        &format!("{ENGAGEMENTS}?list=closed&state=draft"),
        &operator,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (status, _) = call(
        &app,
        &format!("{ENGAGEMENTS}?list=archived"),
        &operator,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn attachment_download_enforces_withdrawal_per_pin_redaction_isolation_and_headers() {
    let pool = crate::test_support::connect_and_migrate_env(
        "OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL",
    )
    .await;
    let root = tempfile::tempdir().unwrap();
    fs::set_permissions(root.path(), fs::Permissions::from_mode(0o700)).unwrap();
    let store = EvidenceStore::open(root.path().to_path_buf()).unwrap();
    let workspace = access::random_token().unwrap();
    let other_workspace = access::random_token().unwrap();
    let state = AppState {
        pool: pool.clone(),
        evidence_store: Some(store),
        access: AccessPolicy::new(ORIGIN, false, false).unwrap(),
        oidc: None,
        github: None,
    };
    let app = crate::handoff_package::signed_app(state, Path::new("unused"));
    let operator = sign_in(&app, &pool, &workspace, "operator", Role::Operator, None).await;
    let auditor_1 = sign_in(&app, &pool, &workspace, "auditor-1", Role::Reviewer, None).await;
    let auditor_2 = sign_in(&app, &pool, &workspace, "auditor-2", Role::Reviewer, None).await;
    let foreign = sign_in(
        &app,
        &pool,
        &other_workspace,
        "operator",
        Role::Operator,
        None,
    )
    .await;

    for check_id in ["chk-iso-1", "chk-iso-2"] {
        sqlx::query(
            "INSERT INTO checks (workspace_id, id, title, description, repository, checked_at, status, rule)
             VALUES ($1, $2, 'Change approval', 'Fixture', 'org/repo', '2026-01-12T00:00:00Z', 'failed', 'Fixture')",
        )
        .bind(&workspace)
        .bind(check_id)
        .execute(&pool)
        .await
        .unwrap();
    }
    let sel_1 = check_selection(&app, &operator, "chk-iso-1").await;
    let sel_2 = check_selection(&app, &operator, "chk-iso-2").await;

    let control = create_control(&app, &workspace, &operator, "ctrl-iso").await;
    let doc_pinned = upload_doc(&app, &workspace, &operator, "pinned-proof", PINNED_PDF).await;
    let pin_pinned = pin_doc_to_control(
        &app,
        &workspace,
        &operator,
        &control,
        &doc_pinned,
        1,
        "pin-1",
    )
    .await;
    let doc_per_pin_red =
        upload_doc(&app, &workspace, &operator, "per-pin-red", EVIDENCE_PDF).await;
    let pin_per_pin_red = pin_doc_to_control(
        &app,
        &workspace,
        &operator,
        &control,
        &doc_per_pin_red,
        1,
        "pin-2",
    )
    .await;
    let per_pin_red_id = upload_doc_redaction(
        &app,
        &workspace,
        &operator,
        &doc_per_pin_red,
        "red-per-pin",
        "per-pin-redacted.pdf",
        REDACTED_PDF,
    )
    .await;
    let doc_class_red = upload_doc(&app, &workspace, &operator, "class-red", SECOND_PDF).await;
    let _class_red_id = upload_doc_redaction(
        &app,
        &workspace,
        &operator,
        &doc_class_red,
        "red-class",
        "class-redacted.pdf",
        SECOND_REDACTED_PDF,
    )
    .await;
    let doc_unpinned = upload_doc(&app, &workspace, &operator, "unpinned-att", EVIDENCE_PDF).await;

    // Create eng_1 (auditor-1), eng_2 (auditor-2), and eng_keep (auditor-1 active anchor).
    let (status, created_1) = call(
        &app,
        ENGAGEMENTS,
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "eng-iso-1",
            "title": "Engagement One",
            "periodFrom": "2026-01-01",
            "periodUntil": "2026-02-01",
            "accessStartsOn": "2026-01-01",
            "accessEndsOn": "2999-12-31",
            "reviewerMemberId": "auditor-1",
            "selections": [sel_1, sel_2],
            "documentVersionSelections": [
                { "controlId": control, "pinId": pin_pinned },
                { "controlId": control, "pinId": pin_per_pin_red },
            ],
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{created_1}");
    let eng_1 = created_1["id"].as_str().unwrap().to_owned();
    let (status, _) = call(
        &app,
        &format!("{ENGAGEMENTS}/{eng_1}/release"),
        &operator,
        Some(json!({ "workspaceId": workspace, "memberId": "operator" })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // Pin a per-pin redaction_id on doc_per_pin_red WITHOUT class-wide export restrictions.
    sqlx::query(
        "UPDATE audit_engagement_document_versions
         SET redaction_id = $4
         WHERE workspace_id = $1 AND engagement_id = $2 AND document_id = $3 AND document_version = 1",
    )
    .bind(&workspace)
    .bind(&eng_1)
    .bind(doc_per_pin_red.parse::<i64>().unwrap())
    .bind(per_pin_red_id)
    .execute(&pool)
    .await
    .unwrap();

    let (status, created_2) = call(
        &app,
        ENGAGEMENTS,
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "eng-iso-2",
            "title": "Engagement Two",
            "periodFrom": "2026-01-01",
            "periodUntil": "2026-02-01",
            "accessStartsOn": "2026-01-01",
            "accessEndsOn": "2999-12-31",
            "reviewerMemberId": "auditor-2",
            "selections": [sel_1],
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{created_2}");
    let eng_2 = created_2["id"].as_str().unwrap().to_owned();
    let (status, _) = call(
        &app,
        &format!("{ENGAGEMENTS}/{eng_2}/release"),
        &operator,
        Some(json!({ "workspaceId": workspace, "memberId": "operator" })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let (status, created_keep) = call(
        &app,
        ENGAGEMENTS,
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "eng-keep",
            "title": "Anchor Engagement",
            "periodFrom": "2026-01-01",
            "periodUntil": "2026-02-01",
            "accessStartsOn": "2026-01-01",
            "accessEndsOn": "2999-12-31",
            "reviewerMemberId": "auditor-1",
            "selections": [sel_1],
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{created_keep}");
    let eng_keep = created_keep["id"].as_str().unwrap().to_owned();
    let (status, _) = call(
        &app,
        &format!("{ENGAGEMENTS}/{eng_keep}/release"),
        &operator,
        Some(json!({ "workspaceId": workspace, "memberId": "operator" })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // Follow-up on chk-iso-1 with 3 responses (pinned doc, per-pin redacted doc, unpinned doc).
    let (status, fu_1) = call(
        &app,
        &format!("{ENGAGEMENTS}/{eng_1}/feedback"),
        &auditor_1,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "auditor-1",
            "requestId": "fu-iso-1",
            "action": "follow_up",
            "selection": sel_1,
            "prompt": "Share supporting proof.",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{fu_1}");
    let fu_1_id = fu_1["id"].as_str().unwrap().to_owned();

    let (status, resp_pinned) = call(
        &app,
        &format!("{ENGAGEMENTS}/{eng_1}/feedback"),
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "resp-pinned",
            "action": "response",
            "followUpId": fu_1_id,
            "note": "Pinned doc attached.",
            "attachment": { "documentId": doc_pinned, "version": 1 },
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{resp_pinned}");
    let resp_pinned_id = resp_pinned["id"].as_str().unwrap().to_owned();

    let (status, resp_per_pin) = call(
        &app,
        &format!("{ENGAGEMENTS}/{eng_1}/feedback"),
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "resp-per-pin",
            "action": "response",
            "followUpId": fu_1_id,
            "note": "Per-pin redacted doc attached.",
            "attachment": { "documentId": doc_per_pin_red, "version": 1 },
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{resp_per_pin}");
    let resp_per_pin_id = resp_per_pin["id"].as_str().unwrap().to_owned();

    let (status, resp_unpinned) = call(
        &app,
        &format!("{ENGAGEMENTS}/{eng_1}/feedback"),
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "resp-unpinned",
            "action": "response",
            "followUpId": fu_1_id,
            "note": "Unpinned doc attached.",
            "attachment": { "documentId": doc_unpinned, "version": 1 },
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{resp_unpinned}");
    let resp_unpinned_id = resp_unpinned["id"].as_str().unwrap().to_owned();

    // 1. Security headers on attachment download.
    let pinned_path = format!("{ENGAGEMENTS}/{eng_1}/feedback/{resp_pinned_id}/attachment");
    let (status, headers, bytes) = raw_response(
        &app,
        Method::GET,
        &pinned_path,
        &auditor_1,
        None,
        Vec::new(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(bytes, PINNED_PDF);
    assert_eq!(headers[header::CONTENT_TYPE], "application/pdf");
    assert!(
        headers[header::CONTENT_DISPOSITION]
            .to_str()
            .unwrap()
            .starts_with("attachment;"),
        "{headers:?}"
    );
    assert_eq!(headers[header::X_CONTENT_TYPE_OPTIONS], "nosniff");
    assert!(
        headers[header::CONTENT_SECURITY_POLICY]
            .to_str()
            .unwrap()
            .contains("default-src 'none'"),
        "{headers:?}"
    );
    assert_eq!(headers[header::CACHE_CONTROL], "no-store");

    // 2. Cross-engagement isolation & IDOR swap & cross-workspace isolation.
    let (status, _) = raw_request(
        &app,
        Method::GET,
        &pinned_path,
        &auditor_2,
        None,
        Vec::new(),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let swapped_path = format!("{ENGAGEMENTS}/{eng_2}/feedback/{resp_pinned_id}/attachment");
    let (status, _) = raw_request(
        &app,
        Method::GET,
        &swapped_path,
        &auditor_2,
        None,
        Vec::new(),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, _) =
        raw_request(&app, Method::GET, &pinned_path, &foreign, None, Vec::new()).await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    // 3. Per-pin redaction_id enforced WITHOUT class-wide restriction on both feedback list and download.
    let (_, rev_thread) = call(
        &app,
        &format!("{ENGAGEMENTS}/{eng_1}/feedback/{fu_1_id}"),
        &auditor_1,
        None,
    )
    .await;
    let per_pin_entry = rev_thread["entries"]
        .as_array()
        .unwrap()
        .iter()
        .find(|entry| entry["id"] == resp_per_pin_id)
        .unwrap();
    assert_eq!(
        per_pin_entry["attachment"]["redacted"], true,
        "{per_pin_entry}"
    );
    let per_pin_path = format!("{ENGAGEMENTS}/{eng_1}/feedback/{resp_per_pin_id}/attachment");
    let (status, headers, red_bytes) = raw_response(
        &app,
        Method::GET,
        &per_pin_path,
        &auditor_1,
        None,
        Vec::new(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(red_bytes, REDACTED_PDF);
    assert_eq!(headers[header::X_CONTENT_TYPE_OPTIONS], "nosniff");

    // 4. Withdrawn pinned document blocks attachment download with 403 audit_record_withdrawn + logs denial,
    // and masks attachment metadata in feedback reads.
    let (status, wd_doc) = call(
        &app,
        &format!("{ENGAGEMENTS}/{eng_1}/documents/{doc_pinned}/versions/1/withdraw"),
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "reason": "Withdrawn pinned proof.",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{wd_doc}");
    let (status, denied_raw) = raw_request(
        &app,
        Method::GET,
        &pinned_path,
        &auditor_1,
        None,
        Vec::new(),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let denied: Value = serde_json::from_slice(&denied_raw).unwrap();
    assert_eq!(denied["error"], "audit_record_withdrawn", "{denied}");

    let (_, thread_after_wd) = call(
        &app,
        &format!("{ENGAGEMENTS}/{eng_1}/feedback/{fu_1_id}"),
        &auditor_1,
        None,
    )
    .await;
    let wd_entry = thread_after_wd["entries"]
        .as_array()
        .unwrap()
        .iter()
        .find(|entry| entry["id"] == resp_pinned_id)
        .unwrap();
    assert_eq!(wd_entry["attachment"]["withdrawn"], true, "{wd_entry}");
    assert_eq!(wd_entry["attachment"]["fileName"], "", "{wd_entry}");
    assert_eq!(wd_entry["attachment"]["sizeBytes"], 0, "{wd_entry}");

    // 5. Withdrawn parent check selection blocks unpinned attachment download with 403 audit_record_withdrawn.
    let unpinned_path = format!("{ENGAGEMENTS}/{eng_1}/feedback/{resp_unpinned_id}/attachment");
    let digest_1 = sel_1["evidenceRevisionDigest"].as_str().unwrap();
    let (status, _) = call(
        &app,
        &format!("{ENGAGEMENTS}/{eng_1}/checks/chk-iso-1/revisions/{digest_1}/withdraw"),
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "wd-parent-chk-1",
            "reason": "Parent check withdrawn.",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, parent_denied_raw) = raw_request(
        &app,
        Method::GET,
        &unpinned_path,
        &auditor_1,
        None,
        Vec::new(),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let parent_denied: Value = serde_json::from_slice(&parent_denied_raw).unwrap();
    assert_eq!(
        parent_denied["error"], "audit_record_withdrawn",
        "{parent_denied}"
    );
    let denied_events: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM access_events
         WHERE workspace_id = $1 AND member_id = 'auditor-1'
           AND kind = 'audit_record_access_denied' AND audit_engagement_id = $2",
    )
    .bind(&workspace)
    .bind(&eng_1)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(
        denied_events >= 2,
        "expected >= 2 audit_record_access_denied events, got {denied_events}"
    );

    // 6. Class-wide restriction serves redacted derivative bytes for follow-up attachment on chk-iso-2.
    let (status, fu_2) = call(
        &app,
        &format!("{ENGAGEMENTS}/{eng_1}/feedback"),
        &auditor_1,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "auditor-1",
            "requestId": "fu-iso-2",
            "action": "follow_up",
            "selection": sel_2,
            "prompt": "Attach redacted log.",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{fu_2}");
    let fu_2_id = fu_2["id"].as_str().unwrap().to_owned();
    let (status, resp_class) = call(
        &app,
        &format!("{ENGAGEMENTS}/{eng_1}/feedback"),
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "resp-class",
            "action": "response",
            "followUpId": fu_2_id,
            "note": "Class-redacted attachment.",
            "attachment": { "documentId": doc_class_red, "version": 1 },
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{resp_class}");
    let resp_class_id = resp_class["id"].as_str().unwrap().to_owned();
    let (status, _) = put_json(
        &app,
        &format!("{ENGAGEMENTS}/{eng_1}/export-restrictions"),
        &operator,
        json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "restrictedExportClasses": ["document_versions"],
            "reason": "Require redacted copies.",
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let class_path = format!("{ENGAGEMENTS}/{eng_1}/feedback/{resp_class_id}/attachment");
    let (status, class_headers, class_bytes) =
        raw_response(&app, Method::GET, &class_path, &auditor_1, None, Vec::new()).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(class_bytes, SECOND_REDACTED_PDF);
    assert_eq!(class_headers[header::X_CONTENT_TYPE_OPTIONS], "nosniff");

    // 7. Removed, expired, and completed reviewer loses attachment access (404) while active on eng_keep.
    for (suffix, mode) in [("rem", "remove"), ("exp", "expire"), ("comp", "complete")] {
        let (status, created_e) = call(
            &app,
            ENGAGEMENTS,
            &operator,
            Some(json!({
                "workspaceId": workspace,
                "memberId": "operator",
                "requestId": format!("eng-{suffix}"),
                "title": format!("Lifecycle {suffix}"),
                "periodFrom": "2026-01-01",
                "periodUntil": "2026-02-01",
                "accessStartsOn": "2026-01-01",
                "accessEndsOn": "2999-12-31",
                "reviewerMemberId": "auditor-1",
                "selections": [sel_1],
            })),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{created_e}");
        let eid = created_e["id"].as_str().unwrap().to_owned();
        let (status, _) = call(
            &app,
            &format!("{ENGAGEMENTS}/{eid}/release"),
            &operator,
            Some(json!({ "workspaceId": workspace, "memberId": "operator" })),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let (status, lfu) = call(
            &app,
            &format!("{ENGAGEMENTS}/{eid}/feedback"),
            &auditor_1,
            Some(json!({
                "workspaceId": workspace,
                "memberId": "auditor-1",
                "requestId": format!("fu-{suffix}"),
                "action": "follow_up",
                "selection": sel_1,
                "prompt": "Provide proof.",
            })),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{lfu}");
        let (status, lresp) = call(
            &app,
            &format!("{ENGAGEMENTS}/{eid}/feedback"),
            &operator,
            Some(json!({
                "workspaceId": workspace,
                "memberId": "operator",
                "requestId": format!("resp-{suffix}"),
                "action": "response",
                "followUpId": lfu["id"].as_str().unwrap(),
                "note": "Proof attached.",
                "attachment": { "documentId": doc_unpinned, "version": 1 },
            })),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{lresp}");
        let lpath = format!(
            "{ENGAGEMENTS}/{eid}/feedback/{}/attachment",
            lresp["id"].as_str().unwrap()
        );
        match mode {
            "remove" => {
                let (status, _) = call(
                    &app,
                    &format!("{ENGAGEMENTS}/{eid}/reviewers/auditor-1/remove"),
                    &operator,
                    Some(json!({
                        "workspaceId": workspace,
                        "memberId": "operator",
                        "requestId": "rm-aud-1",
                    })),
                )
                .await;
                assert_eq!(status, StatusCode::OK);
            }
            "expire" => {
                sqlx::query(
                    "UPDATE audit_engagements SET access_starts_on = '2020-01-01', access_ends_on = '2020-01-02'
                     WHERE workspace_id = $1 AND id = $2",
                )
                .bind(&workspace)
                .bind(&eid)
                .execute(&pool)
                .await
                .unwrap();
            }
            "complete" => {
                let (status, _) = call(
                    &app,
                    &format!("{ENGAGEMENTS}/{eid}/complete"),
                    &operator,
                    Some(json!({
                        "workspaceId": workspace,
                        "memberId": "operator",
                        "requestId": "comp-eng",
                    })),
                )
                .await;
                assert_eq!(status, StatusCode::OK);
            }
            _ => unreachable!(),
        }
        let (status, _) =
            raw_request(&app, Method::GET, &lpath, &auditor_1, None, Vec::new()).await;
        assert_eq!(
            status,
            StatusCode::NOT_FOUND,
            "mode {mode} should deny with 404 while session stays active on eng_keep"
        );
        // Session stays alive on eng_keep.
        let (keep_status, _) =
            call(&app, &format!("{ENGAGEMENTS}/{eng_keep}"), &auditor_1, None).await;
        assert_eq!(
            keep_status,
            StatusCode::OK,
            "mode {mode} must keep session alive"
        );
    }
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn control_owner_does_not_see_engagement_reviews_on_check_review() {
    let pool = crate::test_support::connect_and_migrate_env(
        "OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL",
    )
    .await;
    let workspace = access::random_token().unwrap();
    let state = AppState {
        pool: pool.clone(),
        evidence_store: None,
        access: AccessPolicy::new(ORIGIN, false, false).unwrap(),
        oidc: None,
        github: None,
    };
    let app = crate::handoff_package::signed_app(state, Path::new("unused"));
    let operator = sign_in(&app, &pool, &workspace, "operator", Role::Operator, None).await;
    let control_owner = sign_in(&app, &pool, &workspace, "owner-only", Role::Operator, None).await;
    sqlx::query(
        "UPDATE workspace_members SET presets = $3
         WHERE workspace_id = $1 AND member_id = $2",
    )
    .bind(&workspace)
    .bind("owner-only")
    .bind(&[Preset::ControlOwner][..])
    .execute(&pool)
    .await
    .unwrap();
    let reviewer = sign_in(&app, &pool, &workspace, "auditor", Role::Reviewer, None).await;

    sqlx::query(
        "INSERT INTO checks (workspace_id, id, title, description, repository, checked_at, status, rule)
         VALUES ($1, 'chk-co', 'Owner check', 'Fixture', 'org/repo', '2026-01-12T00:00:00Z', 'failed', 'Fixture')",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();
    let sel = check_selection(&app, &operator, "chk-co").await;

    let (status, created) = call(
        &app,
        ENGAGEMENTS,
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "eng-co",
            "title": "Confidential External Audit",
            "periodFrom": "2026-01-01",
            "periodUntil": "2026-02-01",
            "accessStartsOn": "2026-01-01",
            "accessEndsOn": "2999-12-31",
            "reviewerMemberId": "auditor",
            "selections": [sel],
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let eng_id = created["id"].as_str().unwrap().to_owned();
    let (status, _) = call(
        &app,
        &format!("{ENGAGEMENTS}/{eng_id}/release"),
        &operator,
        Some(json!({ "workspaceId": workspace, "memberId": "operator" })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, _) = call(
        &app,
        &format!("{ENGAGEMENTS}/{eng_id}/feedback"),
        &reviewer,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "auditor",
            "requestId": "disp-co",
            "action": "disposition",
            "selection": sel,
            "disposition": "exception_noted",
            "rationale": "Confidential auditor note.",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);

    let (status, op_review) = call(&app, "/api/checks/chk-co/review", &operator, None).await;
    assert_eq!(status, StatusCode::OK, "{op_review}");
    assert_eq!(
        op_review["engagementReviews"].as_array().unwrap().len(),
        1,
        "{op_review}"
    );

    let (status, co_review) = call(&app, "/api/checks/chk-co/review", &control_owner, None).await;
    assert_eq!(status, StatusCode::OK, "{co_review}");
    assert!(
        co_review.get("engagementReviews").is_none(),
        "ControlOwner without MANAGE_PROGRAM must not see engagementReviews: {co_review}"
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn unpinned_feedback_attachment_is_held_by_open_engagement_until_completed() {
    let pool = crate::test_support::connect_and_migrate_env(
        "OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL",
    )
    .await;
    let root = tempfile::tempdir().unwrap();
    fs::set_permissions(root.path(), fs::Permissions::from_mode(0o700)).unwrap();
    let store = EvidenceStore::open(root.path().to_path_buf()).unwrap();
    let workspace = access::random_token().unwrap();
    let state = AppState {
        pool: pool.clone(),
        evidence_store: Some(store),
        access: AccessPolicy::new(ORIGIN, false, false).unwrap(),
        oidc: None,
        github: None,
    };
    let app = crate::handoff_package::signed_app(state, Path::new("unused"));
    let operator = sign_in(&app, &pool, &workspace, "operator", Role::Operator, None).await;
    let reviewer = sign_in(&app, &pool, &workspace, "auditor", Role::Reviewer, None).await;

    sqlx::query(
        "INSERT INTO checks (workspace_id, id, title, description, repository, checked_at, status, rule)
         VALUES ($1, 'chk-hold', 'Hold check', 'Fixture', 'org/repo', '2026-01-12T00:00:00Z', 'failed', 'Fixture')",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();
    let sel = check_selection(&app, &operator, "chk-hold").await;
    let doc_id = upload_doc(&app, &workspace, &operator, "held-reply-doc", EVIDENCE_PDF).await;

    let (status, created) = call(
        &app,
        ENGAGEMENTS,
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "eng-hold",
            "title": "Hold Engagement",
            "periodFrom": "2026-01-01",
            "periodUntil": "2026-02-01",
            "accessStartsOn": "2026-01-01",
            "accessEndsOn": "2999-12-31",
            "reviewerMemberId": "auditor",
            "selections": [sel],
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let eng_id = created["id"].as_str().unwrap().to_owned();
    let (status, _) = call(
        &app,
        &format!("{ENGAGEMENTS}/{eng_id}/release"),
        &operator,
        Some(json!({ "workspaceId": workspace, "memberId": "operator" })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let (status, fu) = call(
        &app,
        &format!("{ENGAGEMENTS}/{eng_id}/feedback"),
        &reviewer,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "auditor",
            "requestId": "fu-hold",
            "action": "follow_up",
            "selection": sel,
            "prompt": "Attach proof.",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{fu}");
    let (status, resp) = call(
        &app,
        &format!("{ENGAGEMENTS}/{eng_id}/feedback"),
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "resp-hold",
            "action": "response",
            "followUpId": fu["id"].as_str().unwrap(),
            "note": "Unpinned attachment.",
            "attachment": { "documentId": doc_id, "version": 1 },
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{resp}");

    // 1. DELETE /api/documents/{id}/versions/1 reports document_version_held citing eng_id.
    let (status, del_raw) = raw_request(
        &app,
        Method::DELETE,
        &format!("/api/documents/{doc_id}/versions/1"),
        &operator,
        None,
        Vec::new(),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    let del: Value = serde_json::from_slice(&del_raw).unwrap();
    assert_eq!(del["error"], "document_version_held", "{del}");
    assert!(
        del["holders"]
            .as_array()
            .unwrap()
            .iter()
            .any(|h| h["id"] == eng_id),
        "open engagement must hold unpinned feedback attachment: {del}"
    );

    // 2. Retention purge does NOT tombstone the attachment while the engagement is open.
    let (status, _) = put_json(
        &app,
        "/api/retention/rules/uploaded_documents",
        &operator,
        json!({ "workspaceId": workspace, "memberId": "operator", "retentionDays": 1 }),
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
    let (status, run_open) = call(
        &app,
        "/api/retention/run",
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "ret-while-open",
            "evidenceClass": "uploaded_documents",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{run_open}");
    assert_eq!(run_open["deletedCount"], 0, "{run_open}");

    // 3. Once the engagement completes, the hold releases and retention can tombstone it.
    let (status, _) = call(
        &app,
        &format!("{ENGAGEMENTS}/{eng_id}/complete"),
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "complete-hold-eng",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, run_closed) = call(
        &app,
        "/api/retention/run",
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "ret-after-complete",
            "evidenceClass": "uploaded_documents",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{run_closed}");
    assert_eq!(run_closed["deletedCount"], 1, "{run_closed}");
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn document_version_withdrawal_requires_non_empty_reason() {
    let pool = crate::test_support::connect_and_migrate_env(
        "OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL",
    )
    .await;
    let root = tempfile::tempdir().unwrap();
    fs::set_permissions(root.path(), fs::Permissions::from_mode(0o700)).unwrap();
    let store = EvidenceStore::open(root.path().to_path_buf()).unwrap();
    let workspace = access::random_token().unwrap();
    let state = AppState {
        pool: pool.clone(),
        evidence_store: Some(store),
        access: AccessPolicy::new(ORIGIN, false, false).unwrap(),
        oidc: None,
        github: None,
    };
    let app = crate::handoff_package::signed_app(state, Path::new("unused"));
    let operator = sign_in(&app, &pool, &workspace, "operator", Role::Operator, None).await;
    let control = create_control(&app, &workspace, &operator, "ctrl-wd-reason").await;
    let doc_id = upload_doc(&app, &workspace, &operator, "reason-doc", EVIDENCE_PDF).await;
    let pin_id = pin_doc_to_control(
        &app,
        &workspace,
        &operator,
        &control,
        &doc_id,
        1,
        "pin-reason",
    )
    .await;

    let (status, created) = call(
        &app,
        ENGAGEMENTS,
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "eng-wd-reason",
            "title": "Withdraw Reason Test",
            "periodFrom": "2026-01-01",
            "periodUntil": "2026-02-01",
            "accessStartsOn": "2026-01-01",
            "accessEndsOn": "2999-12-31",
            "selections": [],
            "documentVersionSelections": [{ "controlId": control, "pinId": pin_id }],
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let eng_id = created["id"].as_str().unwrap().to_owned();
    let wd_path = format!("{ENGAGEMENTS}/{eng_id}/documents/{doc_id}/versions/1/withdraw");

    // Omitted, null, and whitespace-only reasons all fail with 400.
    for payload in [
        json!({ "workspaceId": workspace, "memberId": "operator" }),
        json!({ "workspaceId": workspace, "memberId": "operator", "reason": null }),
        json!({ "workspaceId": workspace, "memberId": "operator", "reason": "   \t " }),
    ] {
        let (status, body) = call(&app, &wd_path, &operator, Some(payload.clone())).await;
        assert_eq!(
            status,
            StatusCode::BAD_REQUEST,
            "payload {payload} returned {body}"
        );
    }

    // Valid reason is trimmed and stored verbatim in selection and Activity lifecycle event.
    let (status, ok) = call(
        &app,
        &wd_path,
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "reason": "  Replaced by Q2 signed export  ",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{ok}");
    assert_eq!(
        ok["selection"]["withdrawnReason"],
        "Replaced by Q2 signed export"
    );

    let (status, activity) = call(
        &app,
        "/api/workspace/activity?kind=audit_record_withdrawn",
        &operator,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{activity}");
    let withdrawn_events: Vec<&Value> = activity["events"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|e| e["kind"] == "audit_record_withdrawn")
        .collect();
    assert_eq!(withdrawn_events.len(), 1, "{withdrawn_events:?}");
    let expected_target = format!("{doc_id}:v1");
    let detail = &withdrawn_events[0]["lifecycleEvent"];
    assert_eq!(detail["targetKind"], "document_version", "{detail}");
    assert_eq!(detail["targetRef"], expected_target, "{detail}");
    assert_eq!(detail["reason"], "Replaced by Q2 signed export", "{detail}");
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn engagement_list_review_progress_matches_review_summary_when_items_withdrawn() {
    let pool = crate::test_support::connect_and_migrate_env(
        "OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL",
    )
    .await;
    let workspace = access::random_token().unwrap();
    let state = AppState {
        pool: pool.clone(),
        evidence_store: None,
        access: AccessPolicy::new(ORIGIN, false, false).unwrap(),
        oidc: None,
        github: None,
    };
    let app = crate::handoff_package::signed_app(state, Path::new("unused"));
    let operator = sign_in(&app, &pool, &workspace, "operator", Role::Operator, None).await;
    let reviewer = sign_in(&app, &pool, &workspace, "auditor", Role::Reviewer, None).await;

    let mut sels = Vec::new();
    for id in ["chk-p-1", "chk-p-2", "chk-p-3", "chk-p-4"] {
        sqlx::query(
            "INSERT INTO checks (workspace_id, id, title, description, repository, checked_at, status, rule)
             VALUES ($1, $2, 'Progress check', 'Fixture', 'org/repo', '2026-01-12T00:00:00Z', 'passed', 'Fixture')",
        )
        .bind(&workspace)
        .bind(id)
        .execute(&pool)
        .await
        .unwrap();
        sels.push(check_selection(&app, &operator, id).await);
    }

    let (status, created) = call(
        &app,
        ENGAGEMENTS,
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "eng-prog",
            "title": "Progress Parity Audit",
            "periodFrom": "2026-01-01",
            "periodUntil": "2026-02-01",
            "accessStartsOn": "2026-01-01",
            "accessEndsOn": "2999-12-31",
            "reviewerMemberId": "auditor",
            "selections": sels,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let eng_id = created["id"].as_str().unwrap().to_owned();
    let (status, _) = call(
        &app,
        &format!("{ENGAGEMENTS}/{eng_id}/release"),
        &operator,
        Some(json!({ "workspaceId": workspace, "memberId": "operator" })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // Accept chk-p-1 & chk-p-2, flag chk-p-3, leave chk-p-4 waiting.
    for (idx, disp) in [
        (0usize, "accepted"),
        (1, "accepted"),
        (2, "exception_noted"),
    ] {
        let (status, _) = call(
            &app,
            &format!("{ENGAGEMENTS}/{eng_id}/feedback"),
            &reviewer,
            Some(json!({
                "workspaceId": workspace,
                "memberId": "auditor",
                "requestId": format!("disp-p-{idx}"),
                "action": "disposition",
                "selection": sels[idx],
                "disposition": disp,
                "rationale": "Checked.",
            })),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED);
    }

    // Withdraw chk-p-2 (accepted) and chk-p-3 (flagged).
    for (idx, check_id) in [(1usize, "chk-p-2"), (2, "chk-p-3")] {
        let digest = sels[idx]["evidenceRevisionDigest"].as_str().unwrap();
        let (status, _) = call(
            &app,
            &format!("{ENGAGEMENTS}/{eng_id}/checks/{check_id}/revisions/{digest}/withdraw"),
            &operator,
            Some(json!({
                "workspaceId": workspace,
                "memberId": "operator",
                "requestId": format!("wd-p-{idx}"),
                "reason": "Removed from sample.",
            })),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
    }

    let (_, detail) = call(&app, &format!("{ENGAGEMENTS}/{eng_id}"), &operator, None).await;
    let summary = &detail["reviewSummary"];
    assert_eq!(summary["accepted"], 1, "{summary}");
    assert_eq!(summary["flagged"], 0, "{summary}");
    assert_eq!(summary["waitingForReview"], 1, "{summary}");

    let (_, list) = call(&app, ENGAGEMENTS, &operator, None).await;
    let listed = &list["engagements"][0];
    assert_eq!(
        listed["reviewedItems"], 1,
        "reviewedItems must match accepted+flagged: {listed}"
    );
    assert_eq!(listed["itemsToReview"], 1, "{listed}");
    assert_eq!(
        listed["flaggedItems"], 0,
        "flaggedItems must exclude withdrawn items: {listed}"
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn handoff_package_bundles_readable_and_redacted_response_attachments_and_withholds_withdrawn()
 {
    let pool = crate::test_support::connect_and_migrate_env(
        "OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL",
    )
    .await;
    let root = tempfile::tempdir().unwrap();
    fs::set_permissions(root.path(), fs::Permissions::from_mode(0o700)).unwrap();
    let store = EvidenceStore::open(root.path().to_path_buf()).unwrap();
    let workspace = access::random_token().unwrap();
    let state = AppState {
        pool: pool.clone(),
        evidence_store: Some(store),
        access: AccessPolicy::new(ORIGIN, false, false).unwrap(),
        oidc: None,
        github: None,
    };
    let app = crate::handoff_package::signed_app(state, Path::new("unused"));
    let operator = sign_in(&app, &pool, &workspace, "operator", Role::Operator, None).await;
    let reviewer = sign_in(&app, &pool, &workspace, "auditor", Role::Reviewer, None).await;

    sqlx::query(
        "INSERT INTO checks (workspace_id, id, title, description, repository, checked_at, status, rule)
         VALUES ($1, 'chk-zip', 'Handoff check', 'Fixture', 'org/repo', '2026-01-12T00:00:00Z', 'failed', 'Fixture')",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();
    let sel = check_selection(&app, &operator, "chk-zip").await;
    let control = create_control(&app, &workspace, &operator, "ctrl-zip").await;

    // 1. Unrestricted engagement with readable unpinned attachment + withdrawn pinned attachment.
    let doc_ok = upload_doc(&app, &workspace, &operator, "zip-unpinned", EVIDENCE_PDF).await;
    let doc_wd = upload_doc(&app, &workspace, &operator, "zip-withdrawn", PINNED_PDF).await;
    let pin_wd = pin_doc_to_control(
        &app,
        &workspace,
        &operator,
        &control,
        &doc_wd,
        1,
        "pin-zip-wd",
    )
    .await;

    let (status, created_1) = call(
        &app,
        ENGAGEMENTS,
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "eng-zip-1",
            "title": "Handoff Attachment Audit",
            "periodFrom": "2026-01-01",
            "periodUntil": "2026-02-01",
            "accessStartsOn": "2026-01-01",
            "accessEndsOn": "2999-12-31",
            "reviewerMemberId": "auditor",
            "selections": [sel],
            "documentVersionSelections": [{ "controlId": control, "pinId": pin_wd }],
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{created_1}");
    let eng_1 = created_1["id"].as_str().unwrap().to_owned();
    let (status, _) = call(
        &app,
        &format!("{ENGAGEMENTS}/{eng_1}/release"),
        &operator,
        Some(json!({ "workspaceId": workspace, "memberId": "operator" })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let (status, fu_1) = call(
        &app,
        &format!("{ENGAGEMENTS}/{eng_1}/feedback"),
        &reviewer,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "auditor",
            "requestId": "fu-zip-1",
            "action": "follow_up",
            "selection": sel,
            "prompt": "Attach proof for ZIP.",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{fu_1}");
    let fu_1_id = fu_1["id"].as_str().unwrap().to_owned();

    let (status, r_ok) = call(
        &app,
        &format!("{ENGAGEMENTS}/{eng_1}/feedback"),
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "r-zip-ok",
            "action": "response",
            "followUpId": fu_1_id,
            "note": "Unpinned attachment included.",
            "attachment": { "documentId": doc_ok, "version": 1 },
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{r_ok}");
    let r_ok_id = r_ok["id"].as_str().unwrap().to_owned();

    let (status, r_wd) = call(
        &app,
        &format!("{ENGAGEMENTS}/{eng_1}/feedback"),
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "r-zip-wd",
            "action": "response",
            "followUpId": fu_1_id,
            "note": "Withdrawn attachment withheld.",
            "attachment": { "documentId": doc_wd, "version": 1 },
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{r_wd}");
    let r_wd_id = r_wd["id"].as_str().unwrap().to_owned();

    let (status, _) = call(
        &app,
        &format!("{ENGAGEMENTS}/{eng_1}/documents/{doc_wd}/versions/1/withdraw"),
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "reason": "Withheld before handoff export.",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let (status, zip_bytes) = raw_request(
        &app,
        Method::POST,
        &format!("{ENGAGEMENTS}/{eng_1}/export"),
        &reviewer,
        Some("application/json"),
        json!({ "workspaceId": workspace, "memberId": "auditor" })
            .to_string()
            .into_bytes(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let report = verify(&mut Cursor::new(&zip_bytes), None);
    assert!(report.passed(), "{}", report.render());

    let entries: BTreeMap<String, Vec<u8>> = files(&zip_bytes).into_iter().collect();
    let expected_ok_path = document_path(&doc_ok, 1, "zip-unpinned.pdf");
    let forbidden_wd_path = document_path(&doc_wd, 1, "zip-withdrawn.pdf");
    assert_eq!(
        entries.get(&expected_ok_path).map(Vec::as_slice),
        Some(EVIDENCE_PDF),
        "readable unpinned response attachment must be bundled in ZIP"
    );
    assert!(
        !entries.contains_key(&forbidden_wd_path),
        "withdrawn response attachment bytes must NOT be bundled in ZIP"
    );
    let handoff_json: Value = serde_json::from_slice(&entries[HANDOFF_FILE]).unwrap();
    let fb = handoff_json["feedback"].as_array().unwrap();
    let ok_ev = fb.iter().find(|e| e["id"] == r_ok_id).unwrap();
    assert_eq!(ok_ev["attachment"]["file"], expected_ok_path, "{ok_ev}");
    assert_eq!(
        ok_ev["attachment"]["digest"],
        sha256_prefixed(EVIDENCE_PDF),
        "{ok_ev}"
    );
    let wd_ev = fb.iter().find(|e| e["id"] == r_wd_id).unwrap();
    assert_eq!(wd_ev["attachment"]["withdrawn"], true, "{wd_ev}");
    assert_eq!(wd_ev["attachment"]["withheld"], true, "{wd_ev}");
    assert!(wd_ev["attachment"].get("file").is_none(), "{wd_ev}");
    let mf: Value = serde_json::from_slice(&entries[MANIFEST_FILE]).unwrap();
    let fb_section = mf["sections"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["name"] == "dispositionsAndFollowUps")
        .unwrap();
    assert!(
        fb_section["note"]
            .as_str()
            .is_some_and(|n| n.contains("withheld")),
        "manifest dispositionsAndFollowUps section should note withheld attachment: {fb_section}"
    );

    // 2. Restricted engagement: unredacted response attachment blocks export (409),
    // and redacted response attachment bundles redacted bytes and passes offline verification.
    let doc_res = upload_doc(&app, &workspace, &operator, "zip-restricted", SECOND_PDF).await;
    let (status, created_2) = call(
        &app,
        ENGAGEMENTS,
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "eng-zip-2",
            "title": "Restricted Handoff Attachment Audit",
            "periodFrom": "2026-01-01",
            "periodUntil": "2026-02-01",
            "accessStartsOn": "2026-01-01",
            "accessEndsOn": "2999-12-31",
            "reviewerMemberId": "auditor",
            "selections": [sel],
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{created_2}");
    let eng_2 = created_2["id"].as_str().unwrap().to_owned();
    let (status, _) = call(
        &app,
        &format!("{ENGAGEMENTS}/{eng_2}/release"),
        &operator,
        Some(json!({ "workspaceId": workspace, "memberId": "operator" })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, _) = put_json(
        &app,
        &format!("{ENGAGEMENTS}/{eng_2}/export-restrictions"),
        &operator,
        json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "restrictedExportClasses": ["document_versions"],
            "reason": "Require redacted copies.",
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, fu_2) = call(
        &app,
        &format!("{ENGAGEMENTS}/{eng_2}/feedback"),
        &reviewer,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "auditor",
            "requestId": "fu-zip-2",
            "action": "follow_up",
            "selection": sel,
            "prompt": "Attach redacted proof.",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{fu_2}");
    let (status, r_res) = call(
        &app,
        &format!("{ENGAGEMENTS}/{eng_2}/feedback"),
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "r-zip-res",
            "action": "response",
            "followUpId": fu_2["id"].as_str().unwrap(),
            "note": "Needs redaction first.",
            "attachment": { "documentId": doc_res, "version": 1 },
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{r_res}");

    // Unredacted response attachment blocks export with 409 redacted_derivative_required.
    let (status, blocked_raw) = raw_request(
        &app,
        Method::POST,
        &format!("{ENGAGEMENTS}/{eng_2}/export"),
        &reviewer,
        Some("application/json"),
        json!({ "workspaceId": workspace, "memberId": "auditor" })
            .to_string()
            .into_bytes(),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    let blocked: Value = serde_json::from_slice(&blocked_raw).unwrap();
    assert_eq!(
        blocked["error"], "redacted_derivative_required",
        "{blocked}"
    );

    // Upload redacted derivative -> export succeeds with redacted bytes and passes offline verification.
    let _ = upload_doc_redaction(
        &app,
        &workspace,
        &operator,
        &doc_res,
        "red-zip-res",
        "zip-restricted-redacted.pdf",
        SECOND_REDACTED_PDF,
    )
    .await;
    let (status, zip_red_bytes) = raw_request(
        &app,
        Method::POST,
        &format!("{ENGAGEMENTS}/{eng_2}/export"),
        &reviewer,
        Some("application/json"),
        json!({ "workspaceId": workspace, "memberId": "auditor" })
            .to_string()
            .into_bytes(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let report_red = verify(&mut Cursor::new(&zip_red_bytes), None);
    assert!(report_red.passed(), "{}", report_red.render());
    let red_entries: BTreeMap<String, Vec<u8>> = files(&zip_red_bytes).into_iter().collect();
    let expected_red_path = document_path(&doc_res, 1, "zip-restricted-redacted.pdf");
    assert_eq!(
        red_entries.get(&expected_red_path).map(Vec::as_slice),
        Some(SECOND_REDACTED_PDF),
        "redacted response attachment bytes must be bundled in ZIP"
    );
}
