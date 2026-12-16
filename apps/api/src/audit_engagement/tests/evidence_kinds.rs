use open_compliance_core::canonical_json::hex_lower;
use std::{fs, io::Cursor, os::unix::fs::PermissionsExt, path::Path};

use axum::http::Method;
use chrono::{Days, NaiveDate};
use sha2::{Digest, Sha256};

use super::*;
use crate::{
    evidence_store::EvidenceStore,
    handoff_package::{
        format::{HANDOFF_FILE, MANIFEST_FILE},
        signed_app,
        test_support::{archive, files},
        verify::verify,
    },
};

const DATABASE: &str = "OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL";
const POLICIES: &str = "/api/program/policies";
const RISKS: &str = "/api/program/risks";
const STATEMENTS: &str = "/api/program/applicability-statements";
const CANDIDATES: &str = "/api/audit-engagements/evidence-candidates";
const PIN_PDF: &[u8] = b"%PDF-1.7 synthetic pinned access review evidence";
const UPLOAD_PDF: &[u8] = b"%PDF-1.7 synthetic evidence request upload artifact";
const PENDING_PDF: &[u8] = b"%PDF-1.7 synthetic unreviewed evidence request artifact";
const RETURNED_PDF: &[u8] = b"%PDF-1.7 synthetic returned evidence request artifact";
const REJECTED_PDF: &[u8] = b"%PDF-1.7 synthetic rejected evidence request artifact";
const REDACTED_PDF: &[u8] = b"%PDF-1.7 synthetic redacted evidence document";
const FOREIGN_PDF: &[u8] = b"%PDF-1.7 foreign workspace accepted evidence artifact";

fn sha256_prefixed(bytes: &[u8]) -> String {
    format!("sha256:{}", hex_lower(Sha256::digest(bytes)))
}

/// The record IDs that a handoff archive's `folder` names in its paths (`<folder>/<id>/...`).
fn archive_record_ids<'a>(archive_files: &'a [(String, Vec<u8>)], folder: &str) -> Vec<&'a str> {
    archive_files
        .iter()
        .filter_map(|(path, _)| {
            let (id, _) = path
                .strip_prefix(folder)?
                .strip_prefix('/')?
                .split_once('/')?;
            Some(id)
        })
        .collect()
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
    let bytes = to_bytes(response.into_body(), 16 * 1024 * 1024)
        .await
        .unwrap();
    (status, bytes.to_vec())
}

async fn set_display_name(pool: &PgPool, workspace: &str, member: &str, name: &str) {
    sqlx::query(
        "INSERT INTO workspace_member_profiles (workspace_id, member_id, display_name)
         VALUES ($1, $2, $3)
         ON CONFLICT (workspace_id, member_id)
         DO UPDATE SET display_name = EXCLUDED.display_name",
    )
    .bind(workspace)
    .bind(member)
    .bind(name)
    .execute(pool)
    .await
    .unwrap();
}

async fn create_control(
    app: &Router,
    cookie: &str,
    workspace: &str,
    request_id: &str,
    title: &str,
    objective: &str,
) -> String {
    let (status, created) = call(
        app,
        "/api/controls",
        cookie,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": request_id,
            "title": title,
            "scope": "Production",
            "objective": objective,
            "ownerMemberId": "operator",
            "applicability": "applicable",
            "nextReviewOn": "2027-06-01",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    created["control"]["id"].as_str().unwrap().to_owned()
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
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

#[allow(clippy::too_many_arguments)]
async fn submit_request_upload(
    app: &Router,
    operator_cookie: &str,
    participant_cookie: &str,
    workspace: &str,
    control_id: &str,
    tag: &str,
    title: &str,
    file_name: &str,
    pdf: &[u8],
    evidence_day: &str,
    due_day: &str,
) -> (String, String) {
    let (status, req) = call(
        app,
        &format!("/api/controls/{control_id}/evidence-requests"),
        operator_cookie,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": format!("er-create-{tag}"),
            "expectedRevision": 1,
            "assigneeMemberId": "participant",
            "prompt": format!("Provide {title}."),
            "dueOn": due_day,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{tag}: {req}");
    let req_id = req["request"]["id"].as_str().unwrap().to_owned();

    let encoded_title = title.replace(' ', "+");
    let (status, doc_bytes) = raw_request(
        app,
        Method::POST,
        &format!(
            "/api/controls/{control_id}/evidence-requests/{req_id}/documents\
             ?workspaceId={workspace}&memberId=participant&requestId=er-up-{tag}\
             &title={encoded_title}&classification=confidential\
             &fileName={file_name}&sha256={}",
            sha256_prefixed(pdf)
        ),
        participant_cookie,
        Some("application/pdf"),
        pdf.to_vec(),
    )
    .await;
    let doc_resp: Value = serde_json::from_slice(&doc_bytes).unwrap();
    assert_eq!(status, StatusCode::CREATED, "{tag}: {doc_resp}");
    let doc_id = doc_resp["document"]["id"].as_str().unwrap().to_owned();

    let (status, submitted) = call(
        app,
        &format!("/api/controls/{control_id}/evidence-requests/{req_id}/submit"),
        participant_cookie,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "participant",
            "requestId": format!("er-submit-{tag}"),
            "submission": {
                "kind": "document",
                "title": title,
                "documentId": doc_id,
                "version": 1,
                "evidenceOn": evidence_day,
            },
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{tag}: {submitted}");
    (req_id, doc_id)
}

async fn review_request_upload(
    app: &Router,
    operator_cookie: &str,
    workspace: &str,
    control_id: &str,
    req_id: &str,
    tag: &str,
    review: (&str, &str),
) {
    let (decision, reason) = review;
    let (status, body) = call(
        app,
        &format!("/api/controls/{control_id}/evidence-requests/{req_id}/review"),
        operator_cookie,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": format!("er-review-{tag}"),
            "attempt": 1,
            "review": {
                "kind": decision,
                "reason": reason,
            },
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{tag}: {body}");
}

/// Every kind of evidence (check, external report, policy, control revision, control document pin,
/// accepted evidence-request upload, manual evidence, risk revision, applicability statement) pins
/// into an engagement, exposes exact frozen revisions to reviewers without leaking unpinned workspace
/// readiness, updates the unified review-state summary across every kind, and exports in a signed
/// handoff package that catches tampering of any kind offline.
#[tokio::test]
#[ignore = "requires openssl and OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn all_evidence_kinds_pin_review_summarize_and_export_with_offline_tamper_detection() {
    let pool = crate::test_support::connect_and_migrate_env(DATABASE).await;
    let root = tempfile::tempdir().unwrap();
    fs::set_permissions(root.path(), fs::Permissions::from_mode(0o700)).unwrap();
    let store = EvidenceStore::open(root.path().to_path_buf()).unwrap();
    let workspace = access::random_token().unwrap();
    let other_workspace = access::random_token().unwrap();
    let app = signed_app(
        AppState {
            pool: pool.clone(),
            evidence_store: Some(store),
            access: AccessPolicy::new(ORIGIN, false, false).unwrap(),
            oidc: None,
            github: None,
        },
        Path::new("unused"),
    );

    let operator = sign_in(&app, &pool, &workspace, "operator", Role::Operator, None).await;
    let tester = sign_in(&app, &pool, &workspace, "tester", Role::Tester, None).await;
    let reviewer = sign_in(&app, &pool, &workspace, "auditor", Role::Reviewer, None).await;
    let outsider = sign_in(&app, &pool, &workspace, "outsider", Role::Reviewer, None).await;
    let participant = sign_in(
        &app,
        &pool,
        &workspace,
        "participant",
        Role::Participant,
        None,
    )
    .await;
    let foreign_operator = sign_in(
        &app,
        &pool,
        &other_workspace,
        "operator",
        Role::Operator,
        None,
    )
    .await;

    set_display_name(&pool, &workspace, "operator", "Priya Shah").await;
    set_display_name(&pool, &workspace, "tester", "Alex Tester").await;
    set_display_name(&pool, &workspace, "auditor", "Daniel Okafor").await;
    set_display_name(&pool, &workspace, "participant", "Maya Lin").await;
    set_display_name(&pool, &workspace, "outsider", "Sam Outsider").await;

    let today: NaiveDate =
        sqlx::query_scalar("SELECT (statement_timestamp() AT TIME ZONE 'UTC')::date")
            .fetch_one(&pool)
            .await
            .unwrap();
    let period_from = today.checked_sub_days(Days::new(30)).unwrap().to_string();
    let period_until = today.checked_add_days(Days::new(1)).unwrap().to_string();
    let evidence_day = today.checked_sub_days(Days::new(2)).unwrap().to_string();
    let due_day = today.checked_add_days(Days::new(14)).unwrap().to_string();

    // Activate shipped SOC 2 pack so engagement period readiness is computed for operators.
    let (status, body) = call(
        &app,
        "/api/framework-packs/shipped/aicpa-soc2-security/2017/activation",
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "activate-soc2",
            "active": true,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");

    // 1. Check in period.
    let check_merged_at = format!("{evidence_day}T12:00:00Z");
    let check_id = capture(&pool, &workspace, 901, Some(&check_merged_at)).await;
    let check_sel = check_selection(&app, &operator, &check_id).await;

    // 2. External report in period.
    let (status, finding_resp) = call(
        &app,
        FINDINGS,
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "finding-1",
            "title": "Annual Penetration Test",
            "scope": "Production API",
            "testerMemberId": "tester",
            "remediationOwnerMemberId": "operator",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{finding_resp}");
    let finding_id = finding_resp["id"].as_str().unwrap().to_owned();
    let (status, report_resp) = call(
        &app,
        &format!("{FINDINGS}/{finding_id}/reports"),
        &tester,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "tester",
            "requestId": "report-1",
            "assessedOn": evidence_day,
            "outcome": "finding_confirmed",
            "documentReference": "pentest-2026.pdf",
            "documentDigest": sha256_prefixed(b"pentest-report-2026"),
            "summary": "No critical findings identified.",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{report_resp}");
    let report_id = report_resp["id"].as_str().unwrap().to_owned();
    let report_sel = json!({
        "kind": "report",
        "findingId": finding_id,
        "reportId": report_id,
    });

    // 3. Published policy v1 (effective from today, which falls inside [period_from, period_until)).
    let (status, created_policy) = call(
        &app,
        POLICIES,
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "pol-create",
            "title": "Access Control Policy",
            "content": "Revision one: least privilege is enforced on every system.",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{created_policy}");
    let policy_id = created_policy["revision"]["policyId"]
        .as_str()
        .unwrap()
        .to_owned();
    let (status, body) = call(
        &app,
        &format!("{POLICIES}/{policy_id}/revisions/1/review"),
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "pol-review",
            "decision": "approved",
            "reason": "Approved for audit.",
            "singleOperator": true,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    let (status, body) = call(
        &app,
        &format!("{POLICIES}/{policy_id}/revisions/1/publish"),
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "pol-publish",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");

    // 4. Two controls: one pinned, one unpinned (must stay 404 to reviewer).
    let control_id = create_control(
        &app,
        &operator,
        &workspace,
        "ctrl-pinned",
        "Quarterly Access Review",
        "Verify quarterly user access recertification at revision one.",
    )
    .await;
    let unpinned_control_id = create_control(
        &app,
        &operator,
        &workspace,
        "ctrl-unpinned",
        "Unpinned Internal Control",
        "Not shared with this audit engagement.",
    )
    .await;

    // 5. Control document pin (PDF v1).
    let (status, uploaded_pin_doc) = raw_request(
        &app,
        Method::POST,
        &format!(
            "/api/documents?workspaceId={workspace}&memberId=operator&requestId=up-pin\
             &title=Q1+Access+Review&classification=confidential&ownerMemberId=operator\
             &fileName=q1-access-review.pdf&sha256={}",
            sha256_prefixed(PIN_PDF)
        ),
        &operator,
        Some("application/pdf"),
        PIN_PDF.to_vec(),
    )
    .await;
    let uploaded_pin_doc: Value = serde_json::from_slice(&uploaded_pin_doc).unwrap();
    assert_eq!(status, StatusCode::CREATED, "{uploaded_pin_doc}");
    let pin_doc_id = uploaded_pin_doc["document"]["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let (status, pinned_doc_resp) = call(
        &app,
        &format!("/api/controls/{control_id}/document-pins"),
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "pin-doc-1",
            "expectedRevision": 1,
            "documentId": pin_doc_id,
            "version": 1,
            "evidenceOn": evidence_day,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{pinned_doc_resp}");
    let pin_id = pinned_doc_resp["pin"]["id"].as_str().unwrap().to_owned();

    // 6. Evidence-request uploads: one accepted (pinnable), one returned (must be refused).
    let (status, req_accepted) = call(
        &app,
        &format!("/api/controls/{control_id}/evidence-requests"),
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "er-create-accepted",
            "expectedRevision": 1,
            "assigneeMemberId": "participant",
            "prompt": "Provide Q1 privileged access export.",
            "dueOn": due_day,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{req_accepted}");
    let accepted_req_id = req_accepted["request"]["id"].as_str().unwrap().to_owned();

    let (status, req_doc_bytes) = raw_request(
        &app,
        Method::POST,
        &format!(
            "/api/controls/{control_id}/evidence-requests/{accepted_req_id}/documents\
             ?workspaceId={workspace}&memberId=participant&requestId=er-up-1\
             &title=Privileged+Access+Export&classification=confidential\
             &fileName=priv-access-q1.pdf&sha256={}",
            sha256_prefixed(UPLOAD_PDF)
        ),
        &participant,
        Some("application/pdf"),
        UPLOAD_PDF.to_vec(),
    )
    .await;
    let req_doc_resp: Value = serde_json::from_slice(&req_doc_bytes).unwrap();
    assert_eq!(status, StatusCode::CREATED, "{req_doc_resp}");
    let req_doc_id = req_doc_resp["document"]["id"].as_str().unwrap().to_owned();

    let (status, submitted) = call(
        &app,
        &format!("/api/controls/{control_id}/evidence-requests/{accepted_req_id}/submit"),
        &participant,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "participant",
            "requestId": "er-submit-1",
            "submission": {
                "kind": "document",
                "title": "Privileged Access Export",
                "documentId": req_doc_id,
                "version": 1,
                "evidenceOn": evidence_day,
            },
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{submitted}");

    let (status, reviewed) = call(
        &app,
        &format!("/api/controls/{control_id}/evidence-requests/{accepted_req_id}/review"),
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "er-review-1",
            "attempt": 1,
            "review": {
                "kind": "accepted",
                "reason": "Matches production admin roster.",
            },
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{reviewed}");

    // Second request: submitted and unreviewed (pending — must NOT be pinnable or listed).
    let (pending_req_id, _pending_doc_id) = submit_request_upload(
        &app,
        &operator,
        &participant,
        &workspace,
        &control_id,
        "pending",
        "Pending Unreviewed Export",
        "pending.pdf",
        PENDING_PDF,
        &evidence_day,
        &due_day,
    )
    .await;

    // Third request: submitted and returned (must NOT be pinnable or listed in candidates).
    let (returned_req_id, _ret_doc_id) = submit_request_upload(
        &app,
        &operator,
        &participant,
        &workspace,
        &control_id,
        "returned",
        "Incomplete Export",
        "incomplete.pdf",
        RETURNED_PDF,
        &evidence_day,
        &due_day,
    )
    .await;
    review_request_upload(
        &app,
        &operator,
        &workspace,
        &control_id,
        &returned_req_id,
        "returned",
        ("returned", "Missing database administrators."),
    )
    .await;

    // Fourth request: submitted and rejected (must NOT be pinnable or listed in candidates).
    let (rejected_req_id, _rej_doc_id) = submit_request_upload(
        &app,
        &operator,
        &participant,
        &workspace,
        &control_id,
        "rejected",
        "Rejected Export",
        "rejected.pdf",
        REJECTED_PDF,
        &evidence_day,
        &due_day,
    )
    .await;
    review_request_upload(
        &app,
        &operator,
        &workspace,
        &control_id,
        &rejected_req_id,
        "rejected",
        ("rejected", "Wrong environment captured."),
    )
    .await;

    // 7. Manual evidence on the control in period.
    let manual_digest = sha256_prefixed(b"manual-evidence-signoff");
    let (status, manual_resp) = call(
        &app,
        &format!("/api/controls/{control_id}/manual-evidence"),
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "man-1",
            "expectedRevision": 1,
            "title": "Quarterly Sign-off Ticket",
            "documentReference": "SEC-442.pdf",
            "documentDigest": manual_digest,
            "evidenceOn": evidence_day,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{manual_resp}");
    let manual_id = manual_resp["evidence"]["id"].as_str().unwrap().to_owned();

    // 8. Risk at rev 1.
    let (status, risk_resp) = call(
        &app,
        RISKS,
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "risk-1",
            "title": "Dormant Administrator Accounts",
            "riskStatement": "Unused privileged accounts could be abused.",
            "ownerMemberId": "operator",
            "likelihood": "low",
            "impact": "high",
            "treatment": {
                "strategy": "mitigate",
                "rationale": "Automated quarterly revocation.",
            },
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{risk_resp}");
    let risk_id = risk_resp["risk"]["id"].as_str().unwrap().to_owned();

    // 9. Applicability statement.
    let (status, stmt_resp) = call(
        &app,
        STATEMENTS,
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "stmt-1",
            "title": "SOC 2 Applicability Statement",
            "entries": [{"controlId": control_id, "controlRevision": 1}],
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{stmt_resp}");
    let statement_id = stmt_resp["statement"]["id"].as_str().unwrap().to_owned();

    // Create engagement pinning check, report, policy, control, control doc pin, manual evidence,
    // risk, and applicability statement on creation (leaving evidence-request upload to add next).
    let (status, created_eng) = call(
        &app,
        ENGAGEMENTS,
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "eng-all-kinds",
            "title": "SOC 2 Type II — All Evidence Kinds",
            "assuranceType": "soc2_type2",
            "frameworkPack": {
                "origin": "shipped",
                "framework": "aicpa-soc2-security",
                "edition": "2017",
            },
            "periodFrom": period_from,
            "periodUntil": period_until,
            "accessStartsOn": period_from,
            "accessEndsOn": "9999-12-31",
            "reviewerMemberId": "auditor",
            "selections": [check_sel, report_sel],
            "policyVersionSelections": [{"policyId": policy_id, "revision": 1}],
            "controlIds": [control_id],
            "documentVersionSelections": [{
                "controlId": control_id,
                "pinId": pin_id,
            }],
            "manualEvidenceSelections": [{
                "controlId": control_id,
                "manualEvidenceId": manual_id,
            }],
            "riskIds": [risk_id],
            "applicabilityStatementId": statement_id,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{created_eng}");
    let eng_id = created_eng["id"].as_str().unwrap().to_owned();

    // Candidates: control & evidence_request_upload filter kinds work; returned upload is excluded.
    let (status, ctrl_candidates) =
        call(&app, &format!("{CANDIDATES}?kind=control"), &operator, None).await;
    assert_eq!(status, StatusCode::OK, "{ctrl_candidates}");
    let ctrl_items = ctrl_candidates["items"].as_array().unwrap();
    assert!(
        ctrl_items
            .iter()
            .any(|item| item["detail"]["kind"] == "control"
                && item["detail"]["controlId"] == control_id),
        "{ctrl_candidates}"
    );
    assert!(
        ctrl_items.iter().any(|item| {
            item["detail"]["kind"] == "control"
                && item["detail"]["controlId"] == unpinned_control_id
        }),
        "{ctrl_candidates}"
    );

    let (status, upload_candidates) = call(
        &app,
        &format!("{CANDIDATES}?kind=evidence_request_upload"),
        &operator,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{upload_candidates}");
    let upload_items = upload_candidates["items"].as_array().unwrap();
    assert_eq!(upload_items.len(), 1, "{upload_candidates}");
    assert_eq!(upload_items[0]["detail"]["kind"], "evidence_request_upload");
    assert_eq!(
        upload_items[0]["detail"]["evidenceRequestId"],
        accepted_req_id
    );
    assert_eq!(upload_items[0]["detail"]["attempt"], 1);
    assert_eq!(upload_items[0]["detail"]["documentId"], req_doc_id);
    assert_eq!(upload_items[0]["detail"]["reviewDecision"], "accepted");

    // Search branch of candidates also excludes pending, returned, and rejected uploads.
    let (status, search_uploads) = call(
        &app,
        &format!("{CANDIDATES}?kind=evidence_request_upload&search=Export"),
        &operator,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{search_uploads}");
    let search_items = search_uploads["items"].as_array().unwrap();
    assert_eq!(search_items.len(), 1, "{search_uploads}");
    assert_eq!(
        search_items[0]["detail"]["evidenceRequestId"],
        accepted_req_id
    );

    // Period preview marks pending, returned, and rejected uploads unavailable, and accepted in_period.
    let (status, preview_uploads) = call(
        &app,
        "/api/audit-engagements/period-preview",
        &operator,
        Some(json!({
            "periodFrom": period_from,
            "periodUntil": period_until,
            "records": [
                {"kind": "evidence_request_upload", "controlId": control_id, "evidenceRequestId": accepted_req_id, "attempt": 1},
                {"kind": "evidence_request_upload", "controlId": control_id, "evidenceRequestId": pending_req_id, "attempt": 1},
                {"kind": "evidence_request_upload", "controlId": control_id, "evidenceRequestId": returned_req_id, "attempt": 1},
                {"kind": "evidence_request_upload", "controlId": control_id, "evidenceRequestId": rejected_req_id, "attempt": 1},
            ],
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{preview_uploads}");
    let preview_records = preview_uploads["records"].as_array().unwrap();
    assert_eq!(
        preview_records[0]["status"], "in_period",
        "{preview_uploads}"
    );
    assert_eq!(
        preview_records[1]["status"], "unavailable",
        "{preview_uploads}"
    );
    assert_eq!(
        preview_records[2]["status"], "unavailable",
        "{preview_uploads}"
    );
    assert_eq!(
        preview_records[3]["status"], "unavailable",
        "{preview_uploads}"
    );

    // Refusing pending, returned, and rejected evidence-request uploads returns 409 selection_unavailable
    // on both create and add-evidence.
    for (label, bad_req_id) in [
        ("pending", &pending_req_id),
        ("returned", &returned_req_id),
        ("rejected", &rejected_req_id),
    ] {
        let (status, refused_create) = call(
            &app,
            ENGAGEMENTS,
            &operator,
            Some(json!({
                "workspaceId": workspace,
                "memberId": "operator",
                "requestId": format!("eng-refused-{label}"),
                "title": format!("Refused {label} upload"),
                "periodFrom": period_from,
                "periodUntil": period_until,
                "accessStartsOn": period_from,
                "accessEndsOn": "9999-12-31",
                "reviewerMemberId": "auditor",
                "selections": [],
                "evidenceRequestUploadSelections": [{
                    "controlId": control_id,
                    "evidenceRequestId": bad_req_id,
                    "attempt": 1,
                }],
            })),
        )
        .await;
        assert_eq!(
            status,
            StatusCode::CONFLICT,
            "create {label}: {refused_create}"
        );
        assert_eq!(
            refused_create["error"], "selection_unavailable",
            "create {label}: {refused_create}"
        );

        let (status, refused_add) = call(
            &app,
            &format!("{ENGAGEMENTS}/{eng_id}/evidence"),
            &operator,
            Some(json!({
                "workspaceId": workspace,
                "memberId": "operator",
                "evidenceRequestUploadSelections": [{
                    "controlId": control_id,
                    "evidenceRequestId": bad_req_id,
                    "attempt": 1,
                }],
            })),
        )
        .await;
        assert_eq!(status, StatusCode::CONFLICT, "add {label}: {refused_add}");
        assert_eq!(
            refused_add["error"], "selection_unavailable",
            "add {label}: {refused_add}"
        );
    }

    // Non-operators (reviewer, participant) cannot add evidence (403).
    for (cookie, member) in [(&reviewer, "auditor"), (&participant, "participant")] {
        let (status, forbidden_body) = call(
            &app,
            &format!("{ENGAGEMENTS}/{eng_id}/evidence"),
            cookie,
            Some(json!({
                "workspaceId": workspace,
                "memberId": member,
                "evidenceRequestUploadSelections": [{
                    "controlId": control_id,
                    "evidenceRequestId": accepted_req_id,
                    "attempt": 1,
                }],
            })),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{member}: {forbidden_body}");
    }

    // Operator adds the accepted evidence-request upload (201); re-adding is idempotent (200).
    let add_upload = json!({
        "workspaceId": workspace,
        "memberId": "operator",
        "evidenceRequestUploadSelections": [{
            "controlId": control_id,
            "evidenceRequestId": accepted_req_id,
            "attempt": 1,
        }],
    });
    let (status, added) = call(
        &app,
        &format!("{ENGAGEMENTS}/{eng_id}/evidence"),
        &operator,
        Some(add_upload.clone()),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{added}");

    let (status, added_again) = call(
        &app,
        &format!("{ENGAGEMENTS}/{eng_id}/evidence"),
        &operator,
        Some(add_upload),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{added_again}");

    // Release engagement to auditor.
    release(&app, &operator, &created_eng).await;

    // Revise control, policy, and risk AFTER pinning -> engagement MUST preserve revision 1.
    let (status, rev_ctrl) = call(
        &app,
        &format!("/api/controls/{control_id}/revisions"),
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "ctrl-rev2",
            "expectedRevision": 1,
            "title": "Quarterly Access Review — Post-Audit Edit",
            "scope": "Production",
            "objective": "Revised objective that must not appear in pinned engagement.",
            "ownerMemberId": "operator",
            "applicability": "applicable",
            "nextReviewOn": "2027-06-01",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{rev_ctrl}");

    let (status, rev_pol) = call(
        &app,
        &format!("{POLICIES}/{policy_id}/revisions"),
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "pol-rev2",
            "expectedRevision": 1,
            "changeClass": "material",
            "title": "Access Control Policy v2",
            "content": "Revision two: changed after audit pinning.",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{rev_pol}");
    let (status, rev_pol_review) = call(
        &app,
        &format!("{POLICIES}/{policy_id}/revisions/2/review"),
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "pol-rev2-review",
            "decision": "approved",
            "reason": "Post-pinning update.",
            "singleOperator": true,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{rev_pol_review}");
    let (status, rev_pol_pub) = call(
        &app,
        &format!("{POLICIES}/{policy_id}/revisions/2/publish"),
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "pol-rev2-pub",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{rev_pol_pub}");

    let (status, rev_risk) = call(
        &app,
        &format!("{RISKS}/{risk_id}/revisions"),
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "risk-rev2",
            "expectedRevision": 1,
            "title": "Dormant Administrator Accounts v2",
            "riskStatement": "Changed risk statement after pinning.",
            "ownerMemberId": "operator",
            "likelihood": "high",
            "impact": "high",
            "treatment": {
                "strategy": "mitigate",
                "rationale": "Updated rationale.",
            },
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{rev_risk}");

    // Compare operator vs reviewer detail views.
    let (status, op_detail) = call(&app, &format!("{ENGAGEMENTS}/{eng_id}"), &operator, None).await;
    assert_eq!(status, StatusCode::OK, "{op_detail}");
    let (status, rev_detail) =
        call(&app, &format!("{ENGAGEMENTS}/{eng_id}"), &reviewer, None).await;
    assert_eq!(status, StatusCode::OK, "{rev_detail}");

    // Operator gets framework period readiness; reviewer NEVER gets workspace readiness.
    assert!(
        op_detail["frameworkReadiness"].is_object(),
        "expected operator frameworkReadiness: {op_detail}"
    );
    assert!(
        op_detail["frameworkReadiness"]["figure"]["applicable"]
            .as_u64()
            .unwrap()
            > 0,
        "{}",
        op_detail["frameworkReadiness"]
    );
    assert!(
        rev_detail.get("frameworkReadiness").is_none()
            || rev_detail["frameworkReadiness"].is_null(),
        "reviewer must not see workspace readiness: {rev_detail}"
    );

    // Pinned revisions frozen at revision 1 across control, policy, and risk.
    assert_eq!(rev_detail["controls"].as_array().unwrap().len(), 1);
    assert_eq!(rev_detail["controls"][0]["controlId"], control_id);
    assert_eq!(rev_detail["controls"][0]["revision"], 1);
    assert_eq!(
        rev_detail["controls"][0]["title"],
        "Quarterly Access Review"
    );
    assert_eq!(rev_detail["policies"][0]["revision"], 1);
    assert_eq!(rev_detail["policies"][0]["title"], "Access Control Policy");
    assert_eq!(rev_detail["risks"][0]["revision"], 1);
    assert_eq!(
        rev_detail["risks"][0]["title"],
        "Dormant Administrator Accounts"
    );

    // Document versions hold both the control pin (pinId present) and the request upload (evidenceRequestId present).
    let docs = rev_detail["documentVersions"].as_array().unwrap();
    assert_eq!(docs.len(), 2, "{docs:?}");
    assert!(
        docs.iter()
            .any(|d| d["documentId"] == pin_doc_id && d["pinId"] == pin_id)
    );
    assert!(docs.iter().any(|d| {
        d["documentId"] == req_doc_id
            && (d.get("pinId").is_none() || d["pinId"].is_null())
            && d["evidenceRequestId"] == accepted_req_id
            && d["submissionAttempt"] == 1
    }));

    // Initial review summary: 9 items waiting for review across all 9 kinds.
    assert_eq!(rev_detail["reviewSummary"]["accepted"], 0);
    assert_eq!(rev_detail["reviewSummary"]["flagged"], 0);
    assert_eq!(rev_detail["reviewSummary"]["waitingForReview"], 9);
    assert_eq!(rev_detail["reviewSummary"]["notProvided"], 0);
    assert_eq!(
        rev_detail["reviewSummary"]["byKind"]
            .as_array()
            .unwrap()
            .len(),
        9,
        "{}",
        rev_detail["reviewSummary"]
    );

    // List endpoint reports matching reviewItems / itemsToReview.
    let (status, list) = call(&app, ENGAGEMENTS, &reviewer, None).await;
    assert_eq!(status, StatusCode::OK, "{list}");
    let listed = list["engagements"]
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["id"] == eng_id)
        .unwrap();
    assert_eq!(listed["reviewItems"], 9);
    assert_eq!(listed["itemsToReview"], 9);

    // Engagement detail carries frozen rev 1 control fields; unassigned reviewer and foreign
    // workspace receive byte-identical 404, and feedback targeting unpinned rev 2 or unpinned
    // workspace control receives byte-identical 404.
    assert_eq!(
        rev_detail["controls"][0]["objective"],
        "Verify quarterly user access recertification at revision one."
    );
    assert_eq!(rev_detail["controls"][0]["scope"], "Production");
    assert!(
        rev_detail.get("hasFeedback").is_none() || rev_detail["hasFeedback"] == json!(false),
        "expected hasFeedback absent before feedback: {rev_detail}"
    );
    let (outsider_status, outsider_404) = raw_request(
        &app,
        Method::GET,
        &format!("{ENGAGEMENTS}/{eng_id}"),
        &outsider,
        None,
        Vec::new(),
    )
    .await;
    let (foreign_status, foreign_404) = raw_request(
        &app,
        Method::GET,
        &format!("{ENGAGEMENTS}/{eng_id}"),
        &foreign_operator,
        None,
        Vec::new(),
    )
    .await;
    let (rev2_status, rev2_404) = raw_request(
        &app,
        Method::POST,
        &format!("{ENGAGEMENTS}/{eng_id}/feedback"),
        &reviewer,
        Some("application/json"),
        json!({
            "workspaceId": workspace,
            "memberId": "auditor",
            "requestId": "disp-unpinned-rev2",
            "action": "disposition",
            "disposition": "accepted",
            "selection": {"kind": "control", "controlId": control_id, "revision": 2},
            "rationale": "Unpinned revision must be 404.",
        })
        .to_string()
        .into_bytes(),
    )
    .await;
    let (unpinned_status, unpinned_404) = raw_request(
        &app,
        Method::POST,
        &format!("{ENGAGEMENTS}/{eng_id}/feedback"),
        &reviewer,
        Some("application/json"),
        json!({
            "workspaceId": workspace,
            "memberId": "auditor",
            "requestId": "disp-unpinned-ctrl",
            "action": "disposition",
            "disposition": "accepted",
            "selection": {"kind": "control", "controlId": unpinned_control_id, "revision": 1},
            "rationale": "Unpinned control must be 404.",
        })
        .to_string()
        .into_bytes(),
    )
    .await;
    assert_eq!(outsider_status, StatusCode::NOT_FOUND);
    assert_eq!(foreign_status, StatusCode::NOT_FOUND);
    assert_eq!(rev2_status, StatusCode::NOT_FOUND);
    assert_eq!(unpinned_status, StatusCode::NOT_FOUND);
    assert_eq!(foreign_404, outsider_404);
    assert_eq!(unpinned_404, rev2_404);

    // Reviewer downloads both the control document pin and the evidence-request upload bytes.
    for (doc_id, expected_bytes) in [(&pin_doc_id, PIN_PDF), (&req_doc_id, UPLOAD_PDF)] {
        let (status, downloaded) = raw_request(
            &app,
            Method::GET,
            &format!("{ENGAGEMENTS}/{eng_id}/documents/{doc_id}/versions/1/download"),
            &reviewer,
            None,
            Vec::new(),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "doc {doc_id}");
        assert_eq!(downloaded.as_slice(), expected_bytes);
    }

    // Reviewer records dispositions across every kind (6 accepted, 3 flagged).
    let dispositions = [
        (
            "disp-check",
            "accepted",
            json!({"kind": "check", "checkId": check_id, "evidenceRevisionDigest": check_sel["evidenceRevisionDigest"]}),
            "Check passed in period.",
        ),
        (
            "disp-report",
            "exception_noted",
            json!({"kind": "report", "findingId": finding_id, "reportId": report_id}),
            "Need scope addendum for pentest.",
        ),
        (
            "disp-policy",
            "accepted",
            json!({"kind": "policy_version", "policyId": policy_id, "revision": 1}),
            "Policy v1 approved and current.",
        ),
        (
            "disp-pin-doc",
            "accepted",
            json!({"kind": "document_version", "documentId": pin_doc_id, "version": 1}),
            "Access review export verified.",
        ),
        (
            "disp-req-upload",
            "accepted",
            json!({"kind": "document_version", "documentId": req_doc_id, "version": 1}),
            "Evidence request upload matches admin list.",
        ),
        (
            "disp-control",
            "accepted",
            json!({"kind": "control", "controlId": control_id, "revision": 1}),
            "Control design at revision 1 verified.",
        ),
        (
            "disp-manual",
            "follow_up_requested",
            json!({
                "kind": "manual_evidence",
                "controlId": control_id,
                "manualEvidenceId": manual_id,
                "controlRevision": 1,
                "documentDigest": manual_digest,
            }),
            "Ticket link lacks approver timestamp.",
        ),
        (
            "disp-risk",
            "exception_noted",
            json!({"kind": "risk", "riskId": risk_id, "revision": 1}),
            "Confirm mitigation owner sign-off.",
        ),
        (
            "disp-stmt",
            "accepted",
            json!({"kind": "applicability_statement", "statementId": statement_id}),
            "Statement covers in-scope controls.",
        ),
    ];

    for (req_id, state, selection, body_text) in &dispositions {
        let (status, resp) = call(
            &app,
            &format!("{ENGAGEMENTS}/{eng_id}/feedback"),
            &reviewer,
            Some(json!({
                "workspaceId": workspace,
                "memberId": "auditor",
                "requestId": req_id,
                "action": "disposition",
                "disposition": state,
                "selection": selection,
                "rationale": body_text,
            })),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{req_id}: {resp}");
    }

    // Summary reflects 6 accepted, 3 flagged, 0 waiting, 0 notProvided across all 9 kinds.
    let (status, reviewed_detail) =
        call(&app, &format!("{ENGAGEMENTS}/{eng_id}"), &reviewer, None).await;
    assert_eq!(status, StatusCode::OK, "{reviewed_detail}");
    assert_eq!(reviewed_detail["hasFeedback"], true, "{reviewed_detail}");
    assert_eq!(reviewed_detail["reviewSummary"]["accepted"], 6);
    assert_eq!(reviewed_detail["reviewSummary"]["flagged"], 3);
    assert_eq!(reviewed_detail["reviewSummary"]["waitingForReview"], 0);
    assert_eq!(reviewed_detail["reviewSummary"]["notProvided"], 0);

    let kind_row = |k: &str| -> Value {
        reviewed_detail["reviewSummary"]["byKind"]
            .as_array()
            .unwrap()
            .iter()
            .find(|row| row["kind"] == k)
            .cloned()
            .unwrap_or_else(|| panic!("missing kind {k} in {}", reviewed_detail["reviewSummary"]))
    };
    assert_eq!(
        kind_row("control"),
        json!({"kind": "control", "total": 1, "accepted": 1, "waitingForReview": 0, "flagged": 0, "notProvided": 0})
    );
    assert_eq!(
        kind_row("evidence_request_upload"),
        json!({"kind": "evidence_request_upload", "total": 1, "accepted": 1, "waitingForReview": 0, "flagged": 0, "notProvided": 0})
    );
    assert_eq!(
        kind_row("document_version"),
        json!({"kind": "document_version", "total": 1, "accepted": 1, "waitingForReview": 0, "flagged": 0, "notProvided": 0})
    );
    assert_eq!(
        kind_row("manual_evidence"),
        json!({"kind": "manual_evidence", "total": 1, "accepted": 0, "waitingForReview": 0, "flagged": 1, "notProvided": 0})
    );
    assert_eq!(
        kind_row("risk"),
        json!({"kind": "risk", "total": 1, "accepted": 0, "waitingForReview": 0, "flagged": 1, "notProvided": 0})
    );

    let (status, list_after) = call(&app, ENGAGEMENTS, &reviewer, None).await;
    assert_eq!(status, StatusCode::OK, "{list_after}");
    let listed_after = list_after["engagements"]
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["id"] == eng_id)
        .unwrap();
    assert_eq!(listed_after["reviewItems"], 9);
    assert_eq!(listed_after["itemsToReview"], 0);

    // Export preview matches the signed handoff package.
    let (status, preview) = call(
        &app,
        &format!("{ENGAGEMENTS}/{eng_id}/export-preview"),
        &reviewer,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{preview}");
    assert_eq!(preview["sections"]["controls"], 1, "{preview}");
    assert_eq!(preview["sections"]["documentVersions"], 2, "{preview}");

    // Export signed ZIP handoff package and verify offline with origin fingerprint.
    let (status, zip_bytes) = raw_request(
        &app,
        Method::POST,
        &format!("{ENGAGEMENTS}/{eng_id}/export"),
        &reviewer,
        Some("application/json"),
        json!({"workspaceId": workspace, "memberId": "auditor"})
            .to_string()
            .into_bytes(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, history) = call(
        &app,
        &format!("{ENGAGEMENTS}/{eng_id}/exports"),
        &reviewer,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{history}");
    let fingerprint = history["signingFingerprint"].as_str().unwrap().to_owned();

    let report = verify(&mut Cursor::new(&zip_bytes), Some(&fingerprint));
    assert!(report.passed(), "{}", report.render());
    assert!(report.origin_checked);

    let archive_files = files(&zip_bytes);
    let read_entry = |target: &str| -> Vec<u8> {
        archive_files
            .iter()
            .find(|(name, _)| name == target)
            .unwrap_or_else(|| panic!("missing archive entry {target}"))
            .1
            .clone()
    };

    let manifest_json: Value = serde_json::from_slice(&read_entry(MANIFEST_FILE)).unwrap();
    for section_name in ["selectedEvidence", "documentVersions"] {
        let section = manifest_json["sections"]
            .as_array()
            .unwrap()
            .iter()
            .find(|s| s["name"] == section_name)
            .unwrap_or_else(|| panic!("{section_name} section missing from manifest"));
        assert_eq!(section["status"], "included", "{section_name}: {section}");
    }

    let handoff_json: Value = serde_json::from_slice(&read_entry(HANDOFF_FILE)).unwrap();
    assert_eq!(handoff_json["controls"].as_array().unwrap().len(), 1);
    let control_file = handoff_json["controls"][0]["file"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_eq!(
        control_file,
        format!("controls/{control_id}/r1/control.json")
    );
    let manifest_paths: Vec<&str> = manifest_json["files"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|entry| entry["path"].as_str())
        .collect();
    assert!(
        manifest_paths.contains(&control_file.as_str()),
        "manifest missing {control_file}: {manifest_paths:?}"
    );
    let exported_control: Value = serde_json::from_slice(&read_entry(&control_file)).unwrap();
    assert_eq!(exported_control["revision"], 1);
    assert_eq!(
        exported_control["objective"],
        "Verify quarterly user access recertification at revision one."
    );

    let policy_file = handoff_json["policies"][0]["file"]
        .as_str()
        .unwrap()
        .to_owned();
    let doc_files: Vec<String> = handoff_json["documentVersions"]
        .as_array()
        .unwrap()
        .iter()
        .map(|d| d["file"].as_str().unwrap().to_owned())
        .collect();
    assert_eq!(doc_files.len(), 2);

    // Offline tamper detection across every artifact file and handoff.json.
    let mut targets = vec![
        control_file.clone(),
        policy_file.clone(),
        HANDOFF_FILE.to_owned(),
    ];
    targets.extend(doc_files);
    for target in &targets {
        let mut tampered = archive_files.clone();
        let (_, bytes) = tampered
            .iter_mut()
            .find(|(name, _)| name == target)
            .unwrap();
        let mid = bytes.len() / 2;
        bytes[mid] ^= 1;
        let bad_zip = archive(&tampered);
        let bad_report = verify(&mut Cursor::new(&bad_zip), Some(&fingerprint));
        assert!(
            !bad_report.passed(),
            "tampered {target} unexpectedly passed"
        );
        assert!(
            bad_report
                .problems
                .iter()
                .any(|line| line.starts_with(target)),
            "tampered {target} not named: {}",
            bad_report.render()
        );
    }

    // Withdrawing the evidence-request upload moves it to `notProvided` and blocks reviewer feedback.
    let (status, withdrawn) = call(
        &app,
        &format!("{ENGAGEMENTS}/{eng_id}/documents/{req_doc_id}/versions/1/withdraw"),
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "reason": "Replaced by corrected privileged export.",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{withdrawn}");

    let (status, post_withdraw) =
        call(&app, &format!("{ENGAGEMENTS}/{eng_id}"), &reviewer, None).await;
    assert_eq!(status, StatusCode::OK, "{post_withdraw}");
    assert_eq!(post_withdraw["reviewSummary"]["accepted"], 5);
    assert_eq!(post_withdraw["reviewSummary"]["flagged"], 3);
    assert_eq!(post_withdraw["reviewSummary"]["waitingForReview"], 0);
    assert_eq!(post_withdraw["reviewSummary"]["notProvided"], 1);
    let upload_after = post_withdraw["reviewSummary"]["byKind"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["kind"] == "evidence_request_upload")
        .unwrap();
    assert_eq!(upload_after["notProvided"], 1);
    assert_eq!(upload_after["accepted"], 0);

    // Reviewer cannot record feedback on the withdrawn upload.
    let (status, blocked) = call(
        &app,
        &format!("{ENGAGEMENTS}/{eng_id}/feedback"),
        &reviewer,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "auditor",
            "requestId": "disp-after-withdraw",
            "action": "disposition",
            "disposition": "exception_noted",
            "selection": {"kind": "document_version", "documentId": req_doc_id, "version": 1},
            "rationale": "Should fail because withdrawn.",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{blocked}");
    assert_eq!(blocked["error"], "audit_record_withdrawn");

    // Re-exporting after withdrawal still verifies cleanly offline.
    let (status, post_zip) = raw_request(
        &app,
        Method::POST,
        &format!("{ENGAGEMENTS}/{eng_id}/export"),
        &reviewer,
        Some("application/json"),
        json!({"workspaceId": workspace, "memberId": "auditor"})
            .to_string()
            .into_bytes(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let post_report = verify(&mut Cursor::new(&post_zip), Some(&fingerprint));
    assert!(post_report.passed(), "{}", post_report.render());
}

/// `itemsToReview` on `GET /api/audit-engagements` and `GET /api/audit-engagements/{id}` always
/// equals `reviewSummary.waitingForReview`, including when checks or document versions are awaiting
/// a required redacted derivative under `restrictedExportClasses`, resolved through an active
/// redacted derivative, or tombstoned without a redaction.
#[tokio::test]
#[ignore = "requires openssl and OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn items_to_review_matches_review_summary_waiting_for_review_under_redactions_and_tombstones()
{
    let pool = crate::test_support::connect_and_migrate_env(DATABASE).await;
    let root = tempfile::tempdir().unwrap();
    fs::set_permissions(root.path(), fs::Permissions::from_mode(0o700)).unwrap();
    let store = EvidenceStore::open(root.path().to_path_buf()).unwrap();
    let workspace = access::random_token().unwrap();
    let app = signed_app(
        AppState {
            pool: pool.clone(),
            evidence_store: Some(store),
            access: AccessPolicy::new(ORIGIN, false, false).unwrap(),
            oidc: None,
            github: None,
        },
        Path::new("unused"),
    );

    let operator = sign_in(&app, &pool, &workspace, "operator", Role::Operator, None).await;
    let reviewer = sign_in(&app, &pool, &workspace, "auditor", Role::Reviewer, None).await;
    let participant = sign_in(
        &app,
        &pool,
        &workspace,
        "participant",
        Role::Participant,
        None,
    )
    .await;

    let today: NaiveDate =
        sqlx::query_scalar("SELECT (statement_timestamp() AT TIME ZONE 'UTC')::date")
            .fetch_one(&pool)
            .await
            .unwrap();
    let period_from = today.checked_sub_days(Days::new(30)).unwrap().to_string();
    let period_until = today.checked_add_days(Days::new(1)).unwrap().to_string();
    let evidence_day = today.checked_sub_days(Days::new(2)).unwrap().to_string();
    let due_day = today.checked_add_days(Days::new(14)).unwrap().to_string();
    let merged_at = format!("{evidence_day}T12:00:00Z");

    // Two checks, one control document pin, and one accepted evidence-request upload.
    let chk1_id = capture(&pool, &workspace, 951, Some(&merged_at)).await;
    let chk1_sel = check_selection(&app, &operator, &chk1_id).await;
    let chk1_digest = chk1_sel["evidenceRevisionDigest"]
        .as_str()
        .unwrap()
        .to_owned();
    let chk2_id = capture(&pool, &workspace, 952, Some(&merged_at)).await;
    let chk2_sel = check_selection(&app, &operator, &chk2_id).await;
    let chk2_digest = chk2_sel["evidenceRevisionDigest"]
        .as_str()
        .unwrap()
        .to_owned();

    let control_id = create_control(
        &app,
        &operator,
        &workspace,
        "parity-ctrl",
        "Parity Control",
        "Control for itemsToReview parity test.",
    )
    .await;

    let (status, pin_doc_bytes) = raw_request(
        &app,
        Method::POST,
        &format!(
            "/api/documents?workspaceId={workspace}&memberId=operator&requestId=parity-up-1\
             &title=Parity+Doc&classification=confidential&ownerMemberId=operator\
             &fileName=parity-doc.pdf&sha256={}",
            sha256_prefixed(PIN_PDF)
        ),
        &operator,
        Some("application/pdf"),
        PIN_PDF.to_vec(),
    )
    .await;
    let pin_doc_resp: Value = serde_json::from_slice(&pin_doc_bytes).unwrap();
    assert_eq!(status, StatusCode::CREATED, "{pin_doc_resp}");
    let doc1_id = pin_doc_resp["document"]["id"].as_str().unwrap().to_owned();
    let (status, pin_resp) = call(
        &app,
        &format!("/api/controls/{control_id}/document-pins"),
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "parity-pin-1",
            "expectedRevision": 1,
            "documentId": doc1_id,
            "version": 1,
            "evidenceOn": evidence_day,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{pin_resp}");
    let pin_id = pin_resp["pin"]["id"].as_str().unwrap().to_owned();

    let (req_id, doc2_id) = submit_request_upload(
        &app,
        &operator,
        &participant,
        &workspace,
        &control_id,
        "parity-accepted",
        "Parity Upload",
        "parity-upload.pdf",
        UPLOAD_PDF,
        &evidence_day,
        &due_day,
    )
    .await;
    review_request_upload(
        &app,
        &operator,
        &workspace,
        &control_id,
        &req_id,
        "parity-accepted",
        ("accepted", "Verified upload."),
    )
    .await;

    let (status, created) = call(
        &app,
        ENGAGEMENTS,
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "parity-eng",
            "title": "Parity Check Engagement",
            "periodFrom": period_from,
            "periodUntil": period_until,
            "accessStartsOn": period_from,
            "accessEndsOn": "9999-12-31",
            "reviewerMemberId": "auditor",
            "selections": [chk1_sel, chk2_sel],
            "documentVersionSelections": [{"controlId": control_id, "pinId": pin_id}],
            "evidenceRequestUploadSelections": [{"controlId": control_id, "evidenceRequestId": req_id, "attempt": 1}],
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let eng_id = created["id"].as_str().unwrap().to_owned();
    release(&app, &operator, &created).await;

    let assert_parity = |step: &str,
                         list_body: &Value,
                         detail_body: &Value,
                         expected_waiting: i64,
                         expected_not_provided: i64| {
        let listed = list_body["engagements"]
            .as_array()
            .unwrap()
            .iter()
            .find(|e| e["id"] == eng_id)
            .unwrap_or_else(|| panic!("{step}: missing engagement in list"));
        let waiting = detail_body["reviewSummary"]["waitingForReview"]
            .as_i64()
            .unwrap();
        let not_provided = detail_body["reviewSummary"]["notProvided"]
            .as_i64()
            .unwrap();
        let listed_items_to_review = listed["itemsToReview"].as_i64().unwrap();
        let detail_items_to_review = detail_body["engagement"]["itemsToReview"].as_i64().unwrap();
        assert_eq!(
            waiting, expected_waiting,
            "{step}: detail.reviewSummary.waitingForReview: {}",
            detail_body["reviewSummary"]
        );
        assert_eq!(
            not_provided, expected_not_provided,
            "{step}: detail.reviewSummary.notProvided: {}",
            detail_body["reviewSummary"]
        );
        assert_eq!(
            listed_items_to_review, waiting,
            "{step}: list itemsToReview ({listed_items_to_review}) != waitingForReview ({waiting})"
        );
        assert_eq!(
            detail_items_to_review, waiting,
            "{step}: detail engagement.itemsToReview ({detail_items_to_review}) != waitingForReview ({waiting})"
        );
    };

    // 1. All 4 items live and unreviewed -> waiting=4, notProvided=0.
    let (s1, list1) = call(&app, ENGAGEMENTS, &reviewer, None).await;
    let (s2, detail1) = call(&app, &format!("{ENGAGEMENTS}/{eng_id}"), &reviewer, None).await;
    assert_eq!(s1, StatusCode::OK);
    assert_eq!(s2, StatusCode::OK);
    assert_parity("initial live", &list1, &detail1, 4, 0);

    // 2. Restrict both document_versions and check_receipts with no redactions yet -> waiting=0, notProvided=4.
    let (status, restr) = put_json(
        &app,
        &format!("{ENGAGEMENTS}/{eng_id}/export-restrictions"),
        &operator,
        json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "restrictedExportClasses": ["document_versions", "check_receipts"],
            "reason": "Require redacted derivatives for all checks and documents.",
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{restr}");
    let (s1, list2) = call(&app, ENGAGEMENTS, &reviewer, None).await;
    let (s2, detail2) = call(&app, &format!("{ENGAGEMENTS}/{eng_id}"), &reviewer, None).await;
    assert_eq!(s1, StatusCode::OK);
    assert_eq!(s2, StatusCode::OK);
    assert_parity("restricted missing redactions", &list2, &detail2, 0, 4);

    // 3. Prepare active redacted derivatives for chk1 and doc1 -> waiting=2, notProvided=2.
    let (status, _) = raw_request(
        &app,
        Method::POST,
        &format!(
            "/api/documents/{doc1_id}/versions/1/redactions?workspaceId={workspace}&memberId=operator\
             &requestId=parity-doc1-red&fileName=parity-doc-redacted.pdf&sha256={}\
             &redactedFields=personal_email&reason=Prepare%20redacted%20copy",
            sha256_prefixed(REDACTED_PDF)
        ),
        &operator,
        Some("application/pdf"),
        REDACTED_PDF.to_vec(),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let (status, chk1_red) = call(
        &app,
        &format!("/api/checks/{chk1_id}/revisions/{chk1_digest}/redactions"),
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "parity-chk1-red",
            "redactedFields": ["observations.detail"],
            "reason": "Mask observation detail",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{chk1_red}");
    let (s1, list3) = call(&app, ENGAGEMENTS, &reviewer, None).await;
    let (s2, detail3) = call(&app, &format!("{ENGAGEMENTS}/{eng_id}"), &reviewer, None).await;
    assert_eq!(s1, StatusCode::OK);
    assert_eq!(s2, StatusCode::OK);
    assert_parity(
        "restricted with 2 active redactions",
        &list3,
        &detail3,
        2,
        2,
    );

    // 4. Tombstone originals of chk1 and doc1 while restricted export resolves their active redactions:
    //    both stay available through their redactions -> waiting=2, notProvided=2.
    let doc1_num: i64 = doc1_id.parse().unwrap();
    let doc2_num: i64 = doc2_id.parse().unwrap();
    sqlx::query(
        "UPDATE review_evidence_receipts SET tombstoned_at = statement_timestamp()
         WHERE workspace_id = $1 AND check_id = $2 AND evidence_revision_digest = $3",
    )
    .bind(&workspace)
    .bind(&chk1_id)
    .bind(&chk1_digest)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "UPDATE evidence_document_versions SET tombstoned_at = statement_timestamp()
         WHERE workspace_id = $1 AND document_id = $2 AND version = 1",
    )
    .bind(&workspace)
    .bind(doc1_num)
    .execute(&pool)
    .await
    .unwrap();
    let (s1, list4) = call(&app, ENGAGEMENTS, &reviewer, None).await;
    let (s2, detail4) = call(&app, &format!("{ENGAGEMENTS}/{eng_id}"), &reviewer, None).await;
    assert_eq!(s1, StatusCode::OK);
    assert_eq!(s2, StatusCode::OK);
    assert_parity(
        "restricted tombstoned originals with active redactions",
        &list4,
        &detail4,
        2,
        2,
    );

    // 5. Clear export restrictions: chk1 and doc1 are now tombstoned without redaction (notProvided=2),
    //    while chk2 and doc2 are live originals (waiting=2).
    let (status, unrestr) = put_json(
        &app,
        &format!("{ENGAGEMENTS}/{eng_id}/export-restrictions"),
        &operator,
        json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "restrictedExportClasses": [],
            "reason": "Lift export restrictions.",
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{unrestr}");
    let (s1, list5) = call(&app, ENGAGEMENTS, &reviewer, None).await;
    let (s2, detail5) = call(&app, &format!("{ENGAGEMENTS}/{eng_id}"), &reviewer, None).await;
    assert_eq!(s1, StatusCode::OK);
    assert_eq!(s2, StatusCode::OK);
    assert_parity(
        "unrestricted 2 tombstoned without redaction",
        &list5,
        &detail5,
        2,
        2,
    );

    // 6. Tombstone chk2 and doc2 too -> waiting=0, notProvided=4.
    sqlx::query(
        "UPDATE review_evidence_receipts SET tombstoned_at = statement_timestamp()
         WHERE workspace_id = $1 AND check_id = $2 AND evidence_revision_digest = $3",
    )
    .bind(&workspace)
    .bind(&chk2_id)
    .bind(&chk2_digest)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "UPDATE evidence_document_versions SET tombstoned_at = statement_timestamp()
         WHERE workspace_id = $1 AND document_id = $2 AND version = 1",
    )
    .bind(&workspace)
    .bind(doc2_num)
    .execute(&pool)
    .await
    .unwrap();
    let (s1, list6) = call(&app, ENGAGEMENTS, &operator, None).await;
    let (s2, detail6) = call(&app, &format!("{ENGAGEMENTS}/{eng_id}"), &operator, None).await;
    assert_eq!(s1, StatusCode::OK);
    assert_eq!(s2, StatusCode::OK);
    assert_parity("all 4 tombstoned without redaction", &list6, &detail6, 0, 4);
}

/// Controls, accepted evidence-request uploads, and engagements belonging to another workspace must
/// never appear in workspace A's evidence candidates, must report `"unavailable"` with no
/// `governingDate` in `period-preview`, must be refused with 409 `selection_unavailable` on both
/// engagement creation and add-evidence, must return byte-identical 404 on feedback, detail,
/// download, withdraw, export-preview, and export routes, and must never leak into workspace A's
/// engagement detail or export archive.
#[tokio::test]
#[ignore = "requires openssl and OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn foreign_workspace_controls_and_accepted_uploads_cannot_be_listed_pinned_or_exported() {
    let pool = crate::test_support::connect_and_migrate_env(DATABASE).await;
    let root = tempfile::tempdir().unwrap();
    fs::set_permissions(root.path(), fs::Permissions::from_mode(0o700)).unwrap();
    let store = EvidenceStore::open(root.path().to_path_buf()).unwrap();
    let workspace_a = access::random_token().unwrap();
    let workspace_b = access::random_token().unwrap();
    let app = signed_app(
        AppState {
            pool: pool.clone(),
            evidence_store: Some(store),
            access: AccessPolicy::new(ORIGIN, false, false).unwrap(),
            oidc: None,
            github: None,
        },
        Path::new("unused"),
    );

    let operator_a = sign_in(&app, &pool, &workspace_a, "operator", Role::Operator, None).await;
    let reviewer_a = sign_in(&app, &pool, &workspace_a, "auditor", Role::Reviewer, None).await;
    let operator_b = sign_in(&app, &pool, &workspace_b, "operator", Role::Operator, None).await;
    let reviewer_b = sign_in(&app, &pool, &workspace_b, "auditor", Role::Reviewer, None).await;
    let participant_b = sign_in(
        &app,
        &pool,
        &workspace_b,
        "participant",
        Role::Participant,
        None,
    )
    .await;

    let today: NaiveDate =
        sqlx::query_scalar("SELECT (statement_timestamp() AT TIME ZONE 'UTC')::date")
            .fetch_one(&pool)
            .await
            .unwrap();
    let period_from = today.checked_sub_days(Days::new(30)).unwrap().to_string();
    let period_until = today.checked_add_days(Days::new(1)).unwrap().to_string();
    let evidence_day = today.checked_sub_days(Days::new(2)).unwrap().to_string();
    let due_day = today.checked_add_days(Days::new(14)).unwrap().to_string();

    // Workspace A owns one control so it can create a valid engagement for add-evidence and export checks.
    let own_control_id = create_control(
        &app,
        &operator_a,
        &workspace_a,
        "ws-a-ctrl",
        "Workspace A Access Control",
        "Owned by workspace A.",
    )
    .await;

    // Workspace B creates a control and an accepted evidence-request upload.
    let foreign_control_id = create_control(
        &app,
        &operator_b,
        &workspace_b,
        "ws-b-ctrl",
        "Foreign Secret Control",
        "Confidential control belonging strictly to workspace B.",
    )
    .await;
    let (foreign_req_id, foreign_doc_id) = submit_request_upload(
        &app,
        &operator_b,
        &participant_b,
        &workspace_b,
        &foreign_control_id,
        "ws-b-upload",
        "Foreign Secret Upload",
        "foreign-secret.pdf",
        FOREIGN_PDF,
        &evidence_day,
        &due_day,
    )
    .await;
    review_request_upload(
        &app,
        &operator_b,
        &workspace_b,
        &foreign_control_id,
        &foreign_req_id,
        "ws-b-upload",
        ("accepted", "Accepted in workspace B."),
    )
    .await;

    // Confirm workspace B itself sees both candidates (fixtures are genuinely valid and accepted).
    let (status, ws_b_ctrls) = call(
        &app,
        &format!("{CANDIDATES}?kind=control"),
        &operator_b,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{ws_b_ctrls}");
    assert!(
        ws_b_ctrls["items"]
            .as_array()
            .unwrap()
            .iter()
            .any(|item| item["detail"]["controlId"] == foreign_control_id),
        "{ws_b_ctrls}"
    );
    let (status, ws_b_uploads) = call(
        &app,
        &format!("{CANDIDATES}?kind=evidence_request_upload"),
        &operator_b,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{ws_b_uploads}");
    assert!(
        ws_b_uploads["items"]
            .as_array()
            .unwrap()
            .iter()
            .any(|item| item["detail"]["evidenceRequestId"] == foreign_req_id),
        "{ws_b_uploads}"
    );
    let (status, ws_b_preview) = call(
        &app,
        "/api/audit-engagements/period-preview",
        &operator_b,
        Some(json!({
            "periodFrom": period_from,
            "periodUntil": period_until,
            "records": [{
                "kind": "evidence_request_upload",
                "controlId": foreign_control_id,
                "evidenceRequestId": foreign_req_id,
                "attempt": 1,
            }],
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{ws_b_preview}");
    assert_eq!(ws_b_preview["records"][0]["status"], "in_period");
    assert_eq!(ws_b_preview["records"][0]["governingDate"], evidence_day);

    // Workspace B pins its control and accepted upload into a released engagement.
    let (status, created_b) = call(
        &app,
        ENGAGEMENTS,
        &operator_b,
        Some(json!({
            "workspaceId": workspace_b,
            "memberId": "operator",
            "requestId": "ws-b-valid-eng",
            "title": "Workspace B Confidential Engagement",
            "periodFrom": period_from,
            "periodUntil": period_until,
            "accessStartsOn": period_from,
            "accessEndsOn": "9999-12-31",
            "reviewerMemberId": "auditor",
            "selections": [],
            "controlIds": [foreign_control_id],
            "evidenceRequestUploadSelections": [{
                "controlId": foreign_control_id,
                "evidenceRequestId": foreign_req_id,
                "attempt": 1,
            }],
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{created_b}");
    let eng_b_id = created_b["id"].as_str().unwrap().to_owned();
    release(&app, &operator_b, &created_b).await;
    let (status, ws_b_detail) = call(
        &app,
        &format!("{ENGAGEMENTS}/{eng_b_id}"),
        &reviewer_b,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{ws_b_detail}");
    assert_eq!(ws_b_detail["controls"][0]["controlId"], foreign_control_id);
    assert_eq!(
        ws_b_detail["documentVersions"][0]["documentId"],
        foreign_doc_id
    );
    let (status, ws_b_download) = raw_request(
        &app,
        Method::GET,
        &format!("{ENGAGEMENTS}/{eng_b_id}/documents/{foreign_doc_id}/versions/1/download"),
        &reviewer_b,
        None,
        Vec::new(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(ws_b_download.as_slice(), FOREIGN_PDF);

    // 1. Workspace A never sees workspace B's control or accepted upload in candidates (both branches)
    // or period-preview (`governing_request_upload` must not leak workspace B's governingDate).
    for path in [
        format!("{CANDIDATES}?kind=control"),
        format!("{CANDIDATES}?kind=control&search=Foreign"),
    ] {
        let (status, resp) = call(&app, &path, &operator_a, None).await;
        assert_eq!(status, StatusCode::OK, "{path}: {resp}");
        assert!(
            !resp["items"]
                .as_array()
                .unwrap()
                .iter()
                .any(|item| item["detail"]["controlId"] == foreign_control_id),
            "{path} leaked foreign control: {resp}"
        );
    }
    for path in [
        format!("{CANDIDATES}?kind=evidence_request_upload"),
        format!("{CANDIDATES}?kind=evidence_request_upload&search=Foreign"),
    ] {
        let (status, resp) = call(&app, &path, &operator_a, None).await;
        assert_eq!(status, StatusCode::OK, "{path}: {resp}");
        assert!(
            !resp["items"].as_array().unwrap().iter().any(|item| {
                item["detail"]["evidenceRequestId"] == foreign_req_id
                    || item["detail"]["documentId"] == foreign_doc_id
            }),
            "{path} leaked foreign upload: {resp}"
        );
    }
    let (status, preview_a) = call(
        &app,
        "/api/audit-engagements/period-preview",
        &operator_a,
        Some(json!({
            "periodFrom": period_from,
            "periodUntil": period_until,
            "records": [{
                "kind": "evidence_request_upload",
                "controlId": foreign_control_id,
                "evidenceRequestId": foreign_req_id,
                "attempt": 1,
            }],
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{preview_a}");
    let preview_a_record = &preview_a["records"][0];
    assert_eq!(
        preview_a_record["status"], "unavailable",
        "period-preview leaked foreign upload status: {preview_a}"
    );
    assert!(
        preview_a_record.get("governingDate").is_none(),
        "period-preview leaked foreign governingDate: {preview_a}"
    );
    assert!(
        preview_a_record.get("governingDateKind").is_none(),
        "period-preview leaked foreign governingDateKind: {preview_a}"
    );
    assert!(
        !preview_a.to_string().contains(&evidence_day),
        "period-preview leaked foreign evidence date: {preview_a}"
    );

    // 2. Creating an engagement in workspace A with workspace B's control or upload returns 409 selection_unavailable.
    let (status, create_ctrl_err) = call(
        &app,
        ENGAGEMENTS,
        &operator_a,
        Some(json!({
            "workspaceId": workspace_a,
            "memberId": "operator",
            "requestId": "ws-a-create-foreign-ctrl",
            "title": "Cross-workspace control attempt",
            "periodFrom": period_from,
            "periodUntil": period_until,
            "accessStartsOn": period_from,
            "accessEndsOn": "9999-12-31",
            "reviewerMemberId": "auditor",
            "selections": [],
            "controlIds": [foreign_control_id],
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{create_ctrl_err}");
    assert_eq!(create_ctrl_err["error"], "selection_unavailable");

    let (status, create_upload_err) = call(
        &app,
        ENGAGEMENTS,
        &operator_a,
        Some(json!({
            "workspaceId": workspace_a,
            "memberId": "operator",
            "requestId": "ws-a-create-foreign-upload",
            "title": "Cross-workspace upload attempt",
            "periodFrom": period_from,
            "periodUntil": period_until,
            "accessStartsOn": period_from,
            "accessEndsOn": "9999-12-31",
            "reviewerMemberId": "auditor",
            "selections": [],
            "evidenceRequestUploadSelections": [{
                "controlId": foreign_control_id,
                "evidenceRequestId": foreign_req_id,
                "attempt": 1,
            }],
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{create_upload_err}");
    assert_eq!(create_upload_err["error"], "selection_unavailable");

    // 3. Create a valid engagement in workspace A; attempting to add workspace B's control or upload returns 409.
    let (status, created_a) = call(
        &app,
        ENGAGEMENTS,
        &operator_a,
        Some(json!({
            "workspaceId": workspace_a,
            "memberId": "operator",
            "requestId": "ws-a-valid-eng",
            "title": "Workspace A Valid Engagement",
            "periodFrom": period_from,
            "periodUntil": period_until,
            "accessStartsOn": period_from,
            "accessEndsOn": "9999-12-31",
            "reviewerMemberId": "auditor",
            "selections": [],
            "controlIds": [own_control_id],
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{created_a}");
    let eng_a_id = created_a["id"].as_str().unwrap().to_owned();

    let (status, add_ctrl_err) = call(
        &app,
        &format!("{ENGAGEMENTS}/{eng_a_id}/evidence"),
        &operator_a,
        Some(json!({
            "workspaceId": workspace_a,
            "memberId": "operator",
            "controlIds": [foreign_control_id],
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{add_ctrl_err}");
    assert_eq!(add_ctrl_err["error"], "selection_unavailable");

    let (status, add_upload_err) = call(
        &app,
        &format!("{ENGAGEMENTS}/{eng_a_id}/evidence"),
        &operator_a,
        Some(json!({
            "workspaceId": workspace_a,
            "memberId": "operator",
            "evidenceRequestUploadSelections": [{
                "controlId": foreign_control_id,
                "evidenceRequestId": foreign_req_id,
                "attempt": 1,
            }],
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{add_upload_err}");
    assert_eq!(add_upload_err["error"], "selection_unavailable");

    // 4. Release and verify neither workspace B's control nor its upload appears in detail or export.
    release(&app, &operator_a, &created_a).await;
    let (status, detail_a) = call(
        &app,
        &format!("{ENGAGEMENTS}/{eng_a_id}"),
        &reviewer_a,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{detail_a}");
    let detail_ctrls = detail_a["controls"].as_array().unwrap();
    assert_eq!(detail_ctrls.len(), 1, "{detail_a}");
    assert_eq!(detail_ctrls[0]["controlId"], own_control_id);
    assert!(
        detail_a.get("documentVersions").is_none()
            || detail_a["documentVersions"]
                .as_array()
                .is_some_and(Vec::is_empty),
        "unexpected document versions: {detail_a}"
    );
    assert!(!detail_a.to_string().contains("Foreign Secret"));

    let (status, zip_bytes) = raw_request(
        &app,
        Method::POST,
        &format!("{ENGAGEMENTS}/{eng_a_id}/export"),
        &reviewer_a,
        Some("application/json"),
        json!({"workspaceId": workspace_a, "memberId": "auditor"})
            .to_string()
            .into_bytes(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let archive_files = files(&zip_bytes);
    // Each table numbers its own records, so workspace B's document can have the same ID as
    // workspace A's control: compare the ID each record folder names, not parts of a path.
    assert_eq!(
        archive_record_ids(&archive_files, "controls"),
        [own_control_id.as_str()],
        "export archive holds a control other than workspace A's"
    );
    assert_eq!(
        archive_record_ids(&archive_files, "documents"),
        Vec::<&str>::new(),
        "export archive holds a document version"
    );
    for (path, bytes) in &archive_files {
        assert!(
            !bytes.windows(FOREIGN_PDF.len()).any(|w| w == FOREIGN_PDF),
            "export archive leaked foreign PDF bytes in {path}"
        );
        if let Ok(text) = std::str::from_utf8(bytes) {
            assert!(
                !text.contains("Foreign Secret"),
                "export archive leaked foreign content in {path}"
            );
        }
    }

    // 5. Feedback, download, and withdraw on workspace A's engagement with workspace B's control
    // or document ID return byte-identical 404s compared to nonexistent IDs.
    let missing_id = "999999999";
    let has_pdf = |bytes: &[u8]| bytes.windows(FOREIGN_PDF.len()).any(|w| w == FOREIGN_PDF);
    let feedback_payload = |req_id: &str, selection: Value| {
        json!({
            "workspaceId": workspace_a,
            "memberId": "auditor",
            "requestId": req_id,
            "action": "disposition",
            "disposition": "accepted",
            "selection": selection,
            "rationale": "Cross-workspace feedback attempt.",
        })
        .to_string()
        .into_bytes()
    };

    let (missing_ctrl_fb_status, missing_ctrl_fb_404) = raw_request(
        &app,
        Method::POST,
        &format!("{ENGAGEMENTS}/{eng_a_id}/feedback"),
        &reviewer_a,
        Some("application/json"),
        feedback_payload(
            "ws-a-fb-missing-ctrl",
            json!({"kind": "control", "controlId": missing_id, "revision": 1}),
        ),
    )
    .await;
    let (foreign_ctrl_fb_status, foreign_ctrl_fb_404) = raw_request(
        &app,
        Method::POST,
        &format!("{ENGAGEMENTS}/{eng_a_id}/feedback"),
        &reviewer_a,
        Some("application/json"),
        feedback_payload(
            "ws-a-fb-foreign-ctrl",
            json!({"kind": "control", "controlId": foreign_control_id, "revision": 1}),
        ),
    )
    .await;
    assert_eq!(missing_ctrl_fb_status, StatusCode::NOT_FOUND);
    assert_eq!(foreign_ctrl_fb_status, StatusCode::NOT_FOUND);
    assert_eq!(foreign_ctrl_fb_404, missing_ctrl_fb_404);

    let (missing_doc_fb_status, missing_doc_fb_404) = raw_request(
        &app,
        Method::POST,
        &format!("{ENGAGEMENTS}/{eng_a_id}/feedback"),
        &reviewer_a,
        Some("application/json"),
        feedback_payload(
            "ws-a-fb-missing-doc",
            json!({"kind": "document_version", "documentId": missing_id, "version": 1}),
        ),
    )
    .await;
    let (foreign_doc_fb_status, foreign_doc_fb_404) = raw_request(
        &app,
        Method::POST,
        &format!("{ENGAGEMENTS}/{eng_a_id}/feedback"),
        &reviewer_a,
        Some("application/json"),
        feedback_payload(
            "ws-a-fb-foreign-doc",
            json!({"kind": "document_version", "documentId": foreign_doc_id, "version": 1}),
        ),
    )
    .await;
    assert_eq!(missing_doc_fb_status, StatusCode::NOT_FOUND);
    assert_eq!(foreign_doc_fb_status, StatusCode::NOT_FOUND);
    assert_eq!(foreign_doc_fb_404, missing_doc_fb_404);

    for (role_label, cookie) in [("operator", &operator_a), ("reviewer", &reviewer_a)] {
        let (missing_dl_status, missing_dl_404) = raw_request(
            &app,
            Method::GET,
            &format!("{ENGAGEMENTS}/{eng_a_id}/documents/{missing_id}/versions/1/download"),
            cookie,
            None,
            Vec::new(),
        )
        .await;
        let (foreign_dl_status, foreign_dl_404) = raw_request(
            &app,
            Method::GET,
            &format!("{ENGAGEMENTS}/{eng_a_id}/documents/{foreign_doc_id}/versions/1/download"),
            cookie,
            None,
            Vec::new(),
        )
        .await;
        assert_eq!(missing_dl_status, StatusCode::NOT_FOUND, "{role_label}");
        assert_eq!(foreign_dl_status, StatusCode::NOT_FOUND, "{role_label}");
        assert_eq!(foreign_dl_404, missing_dl_404, "{role_label}");
        assert!(!has_pdf(&foreign_dl_404));
    }

    let withdraw_body = json!({
        "workspaceId": workspace_a,
        "memberId": "operator",
        "reason": "Cross-workspace withdraw attempt",
    })
    .to_string()
    .into_bytes();
    let (missing_wd_a_status, missing_wd_a_404) = raw_request(
        &app,
        Method::POST,
        &format!("{ENGAGEMENTS}/{eng_a_id}/documents/{missing_id}/versions/1/withdraw"),
        &operator_a,
        Some("application/json"),
        withdraw_body.clone(),
    )
    .await;
    let (foreign_wd_a_status, foreign_wd_a_404) = raw_request(
        &app,
        Method::POST,
        &format!("{ENGAGEMENTS}/{eng_a_id}/documents/{foreign_doc_id}/versions/1/withdraw"),
        &operator_a,
        Some("application/json"),
        withdraw_body.clone(),
    )
    .await;
    assert_eq!(missing_wd_a_status, StatusCode::NOT_FOUND);
    assert_eq!(foreign_wd_a_status, StatusCode::NOT_FOUND);
    assert_eq!(foreign_wd_a_404, missing_wd_a_404);

    // 6. Workspace A cannot view, download, withdraw, preview-export, export, or post feedback on
    // workspace B's released engagement holding workspace B's control and accepted upload.
    let missing_eng_id = "missing-foreign-engagement";
    for (role_label, member_id, cookie) in [
        ("operator", "operator", &operator_a),
        ("reviewer", "auditor", &reviewer_a),
    ] {
        for suffix in [
            String::new(),
            format!("/documents/{foreign_doc_id}/versions/1/download"),
            "/export-preview".to_owned(),
        ] {
            let (missing_status, missing_404) = raw_request(
                &app,
                Method::GET,
                &format!("{ENGAGEMENTS}/{missing_eng_id}{suffix}"),
                cookie,
                None,
                Vec::new(),
            )
            .await;
            let (foreign_status, foreign_404) = raw_request(
                &app,
                Method::GET,
                &format!("{ENGAGEMENTS}/{eng_b_id}{suffix}"),
                cookie,
                None,
                Vec::new(),
            )
            .await;
            assert_eq!(
                missing_status,
                StatusCode::NOT_FOUND,
                "{role_label} GET {suffix}"
            );
            assert_eq!(
                foreign_status,
                StatusCode::NOT_FOUND,
                "{role_label} GET {suffix}"
            );
            assert_eq!(foreign_404, missing_404, "{role_label} GET {suffix}");
            assert!(!has_pdf(&foreign_404));
            let text = String::from_utf8_lossy(&foreign_404);
            assert!(
                !text.contains("Foreign Secret") && !text.contains("Workspace B Confidential"),
                "{role_label} GET {suffix} leaked foreign content: {text}"
            );
        }

        let export_body = json!({"workspaceId": workspace_a, "memberId": member_id})
            .to_string()
            .into_bytes();
        let (missing_exp_status, missing_exp_404) = raw_request(
            &app,
            Method::POST,
            &format!("{ENGAGEMENTS}/{missing_eng_id}/export"),
            cookie,
            Some("application/json"),
            export_body.clone(),
        )
        .await;
        let (foreign_exp_status, foreign_exp_404) = raw_request(
            &app,
            Method::POST,
            &format!("{ENGAGEMENTS}/{eng_b_id}/export"),
            cookie,
            Some("application/json"),
            export_body,
        )
        .await;
        assert_eq!(
            missing_exp_status,
            StatusCode::NOT_FOUND,
            "{role_label} export"
        );
        assert_eq!(
            foreign_exp_status,
            StatusCode::NOT_FOUND,
            "{role_label} export"
        );
        assert_eq!(foreign_exp_404, missing_exp_404, "{role_label} export");
        assert!(!has_pdf(&foreign_exp_404));
    }

    let (missing_wd_b_status, missing_wd_b_404) = raw_request(
        &app,
        Method::POST,
        &format!("{ENGAGEMENTS}/{missing_eng_id}/documents/{foreign_doc_id}/versions/1/withdraw"),
        &operator_a,
        Some("application/json"),
        withdraw_body.clone(),
    )
    .await;
    let (foreign_wd_b_status, foreign_wd_b_404) = raw_request(
        &app,
        Method::POST,
        &format!("{ENGAGEMENTS}/{eng_b_id}/documents/{foreign_doc_id}/versions/1/withdraw"),
        &operator_a,
        Some("application/json"),
        withdraw_body,
    )
    .await;
    assert_eq!(missing_wd_b_status, StatusCode::NOT_FOUND);
    assert_eq!(foreign_wd_b_status, StatusCode::NOT_FOUND);
    assert_eq!(foreign_wd_b_404, missing_wd_b_404);

    for (tag, selection) in [
        (
            "ctrl",
            json!({"kind": "control", "controlId": foreign_control_id, "revision": 1}),
        ),
        (
            "doc",
            json!({"kind": "document_version", "documentId": foreign_doc_id, "version": 1}),
        ),
    ] {
        let (missing_fb_b_status, missing_fb_b_404) = raw_request(
            &app,
            Method::POST,
            &format!("{ENGAGEMENTS}/{missing_eng_id}/feedback"),
            &reviewer_a,
            Some("application/json"),
            feedback_payload(&format!("ws-a-missing-eng-fb-{tag}"), selection.clone()),
        )
        .await;
        let (foreign_fb_b_status, foreign_fb_b_404) = raw_request(
            &app,
            Method::POST,
            &format!("{ENGAGEMENTS}/{eng_b_id}/feedback"),
            &reviewer_a,
            Some("application/json"),
            feedback_payload(&format!("ws-a-foreign-eng-fb-{tag}"), selection),
        )
        .await;
        assert_eq!(missing_fb_b_status, StatusCode::NOT_FOUND, "{tag}");
        assert_eq!(foreign_fb_b_status, StatusCode::NOT_FOUND, "{tag}");
        assert_eq!(foreign_fb_b_404, missing_fb_b_404, "{tag}");
    }

    // Confirm workspace A's withdraw attempt left workspace B's pinned upload intact and downloadable.
    let (status, ws_b_after_detail) = call(
        &app,
        &format!("{ENGAGEMENTS}/{eng_b_id}"),
        &reviewer_b,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{ws_b_after_detail}");
    assert!(
        ws_b_after_detail["documentVersions"][0]["withdrawnAt"].is_null(),
        "workspace A withdraw mutated workspace B engagement: {ws_b_after_detail}"
    );
    let (status, ws_b_after_dl) = raw_request(
        &app,
        Method::GET,
        &format!("{ENGAGEMENTS}/{eng_b_id}/documents/{foreign_doc_id}/versions/1/download"),
        &reviewer_b,
        None,
        Vec::new(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(ws_b_after_dl.as_slice(), FOREIGN_PDF);
}
