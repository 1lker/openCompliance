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
const RETURNED_PDF: &[u8] = b"%PDF-1.7 synthetic returned evidence request artifact";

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

    // Second request: submitted and returned (must NOT be pinnable or listed in candidates).
    let (status, req_returned) = call(
        &app,
        &format!("/api/controls/{control_id}/evidence-requests"),
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "er-create-returned",
            "expectedRevision": 1,
            "assigneeMemberId": "participant",
            "prompt": "Provide staging access export.",
            "dueOn": due_day,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{req_returned}");
    let returned_req_id = req_returned["request"]["id"].as_str().unwrap().to_owned();

    let (status, ret_doc_bytes) = raw_request(
        &app,
        Method::POST,
        &format!(
            "/api/controls/{control_id}/evidence-requests/{returned_req_id}/documents\
             ?workspaceId={workspace}&memberId=participant&requestId=er-up-ret\
             &title=Incomplete+Export&classification=confidential\
             &fileName=incomplete.pdf&sha256={}",
            sha256_prefixed(RETURNED_PDF)
        ),
        &participant,
        Some("application/pdf"),
        RETURNED_PDF.to_vec(),
    )
    .await;
    let ret_doc_resp: Value = serde_json::from_slice(&ret_doc_bytes).unwrap();
    assert_eq!(status, StatusCode::CREATED, "{ret_doc_resp}");
    let ret_doc_id = ret_doc_resp["document"]["id"].as_str().unwrap().to_owned();

    let (status, body) = call(
        &app,
        &format!("/api/controls/{control_id}/evidence-requests/{returned_req_id}/submit"),
        &participant,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "participant",
            "requestId": "er-submit-ret",
            "submission": {
                "kind": "document",
                "title": "Incomplete Export",
                "documentId": ret_doc_id,
                "version": 1,
                "evidenceOn": evidence_day,
            },
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");

    let (status, body) = call(
        &app,
        &format!("/api/controls/{control_id}/evidence-requests/{returned_req_id}/review"),
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "er-review-ret",
            "attempt": 1,
            "review": {
                "kind": "returned",
                "reason": "Missing database administrators.",
            },
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");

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

    // Refusing a returned evidence-request upload returns 409 selection_unavailable.
    let (status, refused_ret) = call(
        &app,
        &format!("{ENGAGEMENTS}/{eng_id}/evidence"),
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "evidenceRequestUploadSelections": [{
                "controlId": control_id,
                "evidenceRequestId": returned_req_id,
                "attempt": 1,
            }],
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{refused_ret}");
    assert_eq!(refused_ret["error"], "selection_unavailable");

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

    // Pinned control revision endpoint: rev 1 accessible to operator & auditor; rev 2, unpinned
    // control, non-assigned reviewer, and foreign workspace all return byte-identical 404.
    let ctrl_rev1_path = format!("{ENGAGEMENTS}/{eng_id}/controls/{control_id}/revisions/1");
    let (status, read_ctrl_rev1) = call(&app, &ctrl_rev1_path, &reviewer, None).await;
    assert_eq!(status, StatusCode::OK, "{read_ctrl_rev1}");
    assert_eq!(read_ctrl_rev1["control"]["revision"], 1);
    assert_eq!(
        read_ctrl_rev1["control"]["objective"],
        "Verify quarterly user access recertification at revision one."
    );
    let (rev2_status, rev2_404) = raw_request(
        &app,
        Method::GET,
        &format!("{ENGAGEMENTS}/{eng_id}/controls/{control_id}/revisions/2"),
        &reviewer,
        None,
        Vec::new(),
    )
    .await;
    let (unpinned_status, unpinned_404) = raw_request(
        &app,
        Method::GET,
        &format!("{ENGAGEMENTS}/{eng_id}/controls/{unpinned_control_id}/revisions/1"),
        &reviewer,
        None,
        Vec::new(),
    )
    .await;
    let (outsider_status, outsider_404) = raw_request(
        &app,
        Method::GET,
        &ctrl_rev1_path,
        &outsider,
        None,
        Vec::new(),
    )
    .await;
    let (foreign_status, foreign_404) = raw_request(
        &app,
        Method::GET,
        &ctrl_rev1_path,
        &foreign_operator,
        None,
        Vec::new(),
    )
    .await;
    assert_eq!(rev2_status, StatusCode::NOT_FOUND);
    assert_eq!(unpinned_status, StatusCode::NOT_FOUND);
    assert_eq!(outsider_status, StatusCode::NOT_FOUND);
    assert_eq!(foreign_status, StatusCode::NOT_FOUND);
    assert_eq!(unpinned_404, rev2_404);
    assert_eq!(outsider_404, rev2_404);
    assert_eq!(foreign_404, rev2_404);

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
