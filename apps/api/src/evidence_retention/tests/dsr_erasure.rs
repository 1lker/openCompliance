use super::*;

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
