use std::{fs, os::unix::fs::PermissionsExt};

use axum::http::Method;
use sha2::{Digest, Sha256};

use super::*;
use crate::evidence_store::EvidenceStore;

const EVIDENCE_PDF: &[u8] = b"%PDF-1.7 synthetic follow-up attachment";

fn sha256_prefixed(bytes: &[u8]) -> String {
    format!("sha256:{:x}", Sha256::digest(bytes))
}

async fn raw_request(
    app: &Router,
    method: Method,
    path: &str,
    cookie: &str,
    content_type: Option<&str>,
    body: Vec<u8>,
) -> (StatusCode, Vec<u8>) {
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
    let bytes = to_bytes(response.into_body(), usize::MAX).await.unwrap();
    (status, bytes.to_vec())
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
    assert_eq!(eng_reviews[0]["followUps"][0]["status"], "open");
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
        op_review_after_reply["engagementReviews"][0]["followUps"][0]["status"],
        "responded"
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
        op_review_resolved["engagementReviews"][0]["followUps"][0]["status"],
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
}
