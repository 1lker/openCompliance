use open_compliance_core::canonical_json::hex_lower;
use std::{collections::BTreeMap, fs, io::Cursor, os::unix::fs::PermissionsExt};

use axum::http::{HeaderMap, Method};
use sha2::{Digest, Sha256};

use super::*;
use crate::{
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

    // A contributor whose custom role adds program management answers the audit team, but attaches
    // no document: they read none.
    let narrow = sign_in(&app, &pool, &workspace, "narrow", Role::Operator, None).await;
    sqlx::query(
        "UPDATE workspace_members SET presets = '{contributor}'
         WHERE workspace_id = $1 AND member_id = 'narrow'",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "WITH added AS (
            INSERT INTO workspace_custom_roles (workspace_id, name, grants)
            VALUES ($1, 'Program', $2) RETURNING id
         )
         UPDATE workspace_members SET custom_role_id = (SELECT id FROM added)
         WHERE workspace_id = $1 AND member_id = 'narrow'",
    )
    .bind(&workspace)
    .bind(json!([{"capability":"program_management","reach":"workspace"}]))
    .execute(&pool)
    .await
    .unwrap();
    let requests = format!("{ENGAGEMENTS}/{eng_id}/requests");
    let ask = json!({"workspaceId": workspace, "memberId": "narrow", "title": "Approval"});
    let (status, asked) = call(&app, &requests, &narrow, Some(ask)).await;
    assert_eq!(status, StatusCode::CREATED, "{asked}");
    let answers = format!(
        "{requests}/{}/answers",
        asked["request"]["id"].as_str().unwrap()
    );
    let attached = json!({"documentId": doc_id, "version": 1});
    let mut refused = Vec::new();
    for (path, body) in [
        (
            answers,
            json!({"workspaceId": workspace, "memberId": "narrow", "note": "Attached",
                "attachment": attached}),
        ),
        (
            format!("{ENGAGEMENTS}/{eng_id}/feedback"),
            json!({"workspaceId": workspace, "memberId": "narrow", "requestId": "narrow",
                "action": "response", "followUpId": fu_id, "note": "Attached",
                "attachment": attached}),
        ),
    ] {
        refused.push(call(&app, &path, &narrow, Some(body)).await.0);
    }
    assert_eq!(refused, [StatusCode::NOT_FOUND; 2]);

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
