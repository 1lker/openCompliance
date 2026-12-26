use super::*;

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn dsr_erasure_uses_shared_tombstone_path_enforces_legal_basis_and_idempotency() {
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
    assert_eq!(missing_basis["blockedItems"][0]["documentTitle"], "DsrHeld");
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
    // Their name was corrected in People before they became a member.
    sqlx::query(
        "WITH person AS (
             INSERT INTO policy_directory_people (workspace_id, member_id, display_name, email, department, external_ref, active, left_on, left_at)
             VALUES ($1, 'erased-person', 'Secret Person Name', 'secret.person@example.test', 'Secret Team', 'bamboohr:erased-1', false, now(), now())
             ON CONFLICT (workspace_id, member_id) WHERE member_id IS NOT NULL DO UPDATE
                 SET email = EXCLUDED.email, department = EXCLUDED.department, external_ref = EXCLUDED.external_ref
             RETURNING id)
         INSERT INTO access_events (workspace_id, member_id, kind, person_change)
         SELECT $1, 'operator', 'people_person_corrected', jsonb_build_object(
             'personId', id::text, 'changedFields', jsonb_build_array('displayName'),
             'previous', jsonb_build_object('displayName', 'Secret Persn Name', 'email', 'secret.person@example.test', 'department', null),
             'new', jsonb_build_object('displayName', 'Secret Person Name', 'email', 'secret.person@example.test', 'department', null))
         FROM person",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();
    // What they stated about their own computer, now and before.
    sqlx::query(
        "INSERT INTO device_statements (workspace_id, person_id, platform, disk_encryption, screen_lock,
                                        updates, malware_protection, renew_on)
         SELECT workspace_id, id, 'macos', 'yes', 'no', 'unsure', 'yes', current_date + 90
         FROM policy_directory_people, generate_series(1, 2)
         WHERE workspace_id = $1 AND member_id = 'erased-person'",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();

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
    let stated: i64 =
        sqlx::query_scalar("SELECT count(*) FROM device_statements WHERE workspace_id = $1")
            .bind(&workspace)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(stated, 0);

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

    // Activity still says which detail was corrected, without the name or address.
    let (status, activity) = send_json(
        &app,
        Method::GET,
        "/api/workspace/activity?kind=people_person_corrected",
        &operator,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{activity}");
    let change = &activity["events"][0]["personChange"];
    assert_eq!(change["changedFields"], json!(["displayName"]));
    assert!(!change.to_string().contains("ecret"), "{change}");

    // Somebody in People who never had an account is erased by their entry, together with the account
    // their directory no longer lists, and so are administrators of Okta and Microsoft Entra ID.
    // The account the directory still lists is marked to go once it does not.
    let entra_admin = "00000000-0000-4000-8000-000000000001";
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
        "INSERT INTO people_sources (workspace_id, provider, chosen_by_member_id)
             VALUES ('{workspace}', 'okta', 'operator');
         INSERT INTO people_source_accounts
             (workspace_id, provider, account_id, email, display_name, state, source_status, created_on, state_since)
             VALUES ('{workspace}', 'okta', 'gone', 'secret.hire@example.test', 'Secret Hire', 'deleted', 'DELETED', current_date - 9, current_date),
                    ('{workspace}', 'okta', 'listed', 'secret.hire@example.test', 'Secret Hire', 'suspended', 'SUSPENDED', current_date - 9, current_date),
                    ('{workspace}', 'okta', 'early', 'secret.hire@example.test', 'New Holder', 'deleted', 'DELETED', current_date + 1, current_date + 2),
                    ('{workspace}', 'okta', 'undated', 'secret.hire@example.test', NULL, 'deleted', 'DELETED', NULL, NULL);
         INSERT INTO system_account_sources (workspace_id, provider, attempted_connection, next_read_at, read_at, scope)
             VALUES ('{workspace}', 'slack', repeat('0', 64), now(), now() + interval '3 days', repeat('0', 64)),
                    ('{workspace}', 'sentry', repeat('0', 64), now(), now(), repeat('0', 64)),
                    ('{workspace}', 'aws', repeat('0', 64), now(), now(), repeat('0', 64));
         INSERT INTO system_accounts (workspace_id, provider, account_key, account, email, reach,
                 first_listed_at, last_listed_at, closed_at)
             VALUES ('{workspace}', 'slack', 'closed', 'hire', 'secret.hire@example.test', 'usual', now() - interval '2 days', now() - interval '2 days', now()),
                    ('{workspace}', 'slack', 'open', 'hire', 'secret.hire@example.test', 'usual', now(), now(), NULL),
                    -- Slack was connected after they left, so an account of theirs may be first listed now.
                    ('{workspace}', 'slack', 'late', 'hire.late', 'secret.hire@example.test', 'usual',
                     now() + interval '1 day', now() + interval '3 days', NULL),
                    ('{workspace}', 'slack', 'early', 'hire.new', 'secret.hire@example.test', 'usual',
                     now() + interval '1 day', now() + interval '1 day', now() + interval '2 days');
         INSERT INTO system_account_history (workspace_id, provider, scope, account_key, account, email, roles, reach,
                 blocked, first_read_at, last_read_at, unlisted_since, closed_at)
             SELECT workspace_id, provider, repeat('0', 64), account_key, account, email, '{{admin}}', 'high', false,
                    first_listed_at, last_listed_at, closed_at - interval '1 hour', closed_at
             FROM system_accounts WHERE workspace_id = '{workspace}';
         -- An account of theirs that was away before under a name nobody can tell, so that name stays.
         INSERT INTO system_account_reads (workspace_id, provider, scope, read_at)
             VALUES ('{workspace}', 'slack', repeat('0', 64), now() - interval '8 days');
         INSERT INTO system_account_history (workspace_id, provider, scope, account_key, account, email, roles, reach,
                 blocked, first_read_at, last_read_at, unlisted_since, closed_at)
             VALUES ('{workspace}', 'slack', repeat('0', 64), 'gapped', 'second', 'second@example.test', '{{admin}}', 'high', false,
                     now() - interval '9 days', now() - interval '9 days', NULL, NULL),
                    ('{workspace}', 'slack', repeat('0', 64), 'gapped', 'hire.back', 'secret.hire@example.test', '{{admin}}', 'high', false,
                     now() - interval '4 days', now() - interval '3 days', now() - interval '2 days', now() - interval '1 day');
         -- First seen after they left, but no read in between covered these: the reads had stopped, or
         -- only the other AWS account was read. So they may have been theirs.
         INSERT INTO system_account_reads (workspace_id, provider, scope, read_at, aws_accounts)
             VALUES ('{workspace}', 'sentry', repeat('0', 64), now() - interval '3 days', NULL),
                    ('{workspace}', 'sentry', repeat('0', 64), now() + interval '8 days', NULL),
                    ('{workspace}', 'aws', repeat('0', 64), now() - interval '3 days', '{{111111111111}}'),
                    ('{workspace}', 'aws', repeat('0', 64), now() + interval '5 days', '{{111111111111}}');
         INSERT INTO system_account_history (workspace_id, provider, scope, account_key, account, email, roles, reach,
                 blocked, first_read_at, last_read_at)
             VALUES ('{workspace}', 'sentry', repeat('0', 64), 'paused', 'hire.paused', 'secret.hire@example.test', '{{admin}}', 'high', false,
                     now() + interval '6 days', now() + interval '6 days'),
                    ('{workspace}', 'aws', repeat('0', 64), '222222222222/added', 'hire.added', 'secret.hire@example.test', '{{admin}}', 'high', false,
                     now() + interval '6 days', now() + interval '6 days');
         -- The reads stopped covering that account, so nobody knows whether it has closed.
         UPDATE system_account_history SET unread_since = now() + interval '7 days'
             WHERE workspace_id = '{workspace}' AND account_key = 'paused';
         INSERT INTO system_account_history (workspace_id, provider, scope, account_key, account, email, roles, reach,
                 blocked, first_read_at, last_read_at)
             VALUES ('{workspace}', 'sentry', repeat('0', 64), 'paused', 'pause.second', 'second.pause@example.test', '{{admin}}', 'high', false,
                     now() - interval '3 days', now() - interval '3 days'),
                    ('{workspace}', 'sentry', repeat('0', 64), 'paused', 'pause.first', 'first.pause@example.test', '{{admin}}', 'high', false,
                     now() - interval '4 days', now() - interval '4 days');
         -- The closed account under an older address, and before that somebody else's.
         INSERT INTO system_account_history (workspace_id, provider, scope, account_key, account, email, roles, reach,
                 blocked, first_read_at, last_read_at)
             VALUES ('{workspace}', 'slack', repeat('0', 64), 'closed', 'old', 'secret.maiden@example.test', '{{admin}}', 'high', false, now() - interval '3 days', now() - interval '3 days'),
                    ('{workspace}', 'slack', repeat('0', 64), 'closed', 'namesake', 'namesake@example.test', '{{admin}}', 'high', false, now() - interval '5 days', now() - interval '5 days');
         INSERT INTO okta_admin_accounts (workspace_id, user_id, login)
             VALUES ('{workspace}', 'o1', 'secret.admin@example.test');
         INSERT INTO entra_admin_accounts (workspace_id, object_id, display_name)
             VALUES ('{workspace}', '{entra_admin}', 'Secret Admin');"
    )))
    .execute(&pool)
    .await
    .unwrap();
    let person: i64 = sqlx::query_scalar(
        "WITH person AS (
             INSERT INTO policy_directory_people
                 (workspace_id, external_ref, display_name, email, department, active, left_on, left_at)
             VALUES ($1, 'bamboohr:hire-1', 'Secret Hire', 'secret.hire@example.test', 'Secret Team', false, now(), now())
             RETURNING id),
         corrected AS (
             INSERT INTO access_events (workspace_id, member_id, kind, person_change)
             SELECT $1, 'operator', 'people_person_corrected', jsonb_build_object(
                 'personId', id::text, 'changedFields', jsonb_build_array('displayName'),
                 'previous', jsonb_build_object('displayName', 'Secret Hir', 'email', null, 'department', null),
                 'new', jsonb_build_object('displayName', 'Secret Hire', 'email', null, 'department', null))
             FROM person),
         replied AS (
             INSERT INTO policy_distribution_requests
                 (workspace_id, actor_member_id, scope_kind, request_id, request_fingerprint, response_json)
             SELECT $1, 'operator', 'create_person', 'hire', 'sha256:' || repeat('0', 64),
                 jsonb_build_object('person', jsonb_build_object('id', id::text, 'displayName', 'Secret Hire',
                     'email', 'secret.hire@example.test', 'externalRef', null, 'joinedOn', '2026-01-01',
                     'groups', jsonb_build_array(jsonb_build_object('id', id::text, 'name', 'Group'))),
                     'members', jsonb_build_array(jsonb_build_object('personId', id::text,
                         'displayName', 'Secret Hire', 'email', 'secret.hire@example.test')))
             FROM person)
         SELECT id FROM person",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    // Their address goes to somebody who starts in five days. What was over before is not theirs; an account
    // that still works, one made for them in advance and one without dates may be, and stay.
    sqlx::query(
        "INSERT INTO policy_directory_people
             (workspace_id, display_name, email, active, joined_on, joined_on_known)
         VALUES ($1, 'New Holder', 'secret.hire@example.test', true, current_date + 5, true)",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();
    // Notices about their departure and first weeks, beside one about somebody else with the same name.
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
        r#"WITH namesake AS (
             INSERT INTO policy_directory_people (workspace_id, external_ref, display_name, email, active)
             VALUES ('{workspace}', 'bamboohr:hire-2', 'Secret Hire', 'namesake@example.test', true) RETURNING id),
         hires AS (
             INSERT INTO new_hires (workspace_id, person_id, start_on)
             SELECT '{workspace}', id, current_date FROM namesake
             UNION ALL SELECT '{workspace}', {person}, current_date RETURNING id),
         departures AS (
             INSERT INTO policy_directory_person_departures (workspace_id, person_id, left_on, reason)
             VALUES ('{workspace}', {person}, current_date, 'Left') RETURNING id),
         notices AS (
             SELECT 'new_hire' AS kind, 'A new hire step is overdue' AS head, id, '/people?tab=new-hires&peek=' || id AS link FROM hires
             UNION ALL SELECT 'offboarding', 'Offboarding is overdue', id, '/people?tab=leavers&peek=' || id FROM departures),
         events AS (
             INSERT INTO notification_events (workspace_id, event_kind, category, dedupe_key, target_kind,
                 target_id, target_title, link_path, recipient_scope, processed_at)
             SELECT '{workspace}', kind || '_overdue', 'due_reminders', kind || id, kind, id::text,
                 'Secret Hire: Laptop', link, '{{}}', now() FROM notices),
         inbox AS (
             INSERT INTO in_app_notifications (workspace_id, recipient_member_id, category, event_kind,
                 dedupe_key, title, target_kind, target_id, target_title, link_path)
             SELECT '{workspace}', 'operator', 'due_reminders', kind || '_overdue', kind || id,
                 head || ' for Secret Hire: Laptop', kind, id::text, head || ' for Secret Hire: Laptop', link FROM notices),
         mailed AS (
             INSERT INTO notification_deliveries (workspace_id, event, channel, recipient_member_id, dedupe_key, status, finished_at, message)
             SELECT '{workspace}', kind || '_overdue', 'email', 'operator', kind || id, 'sent', now(), jsonb_build_object(
                 'event', 'update', 'headline', head || ' for Secret Hire: Laptop', 'targetKind', kind,
                 'targetId', id::text, 'said', jsonb_build_object('key', 'k', 'title', 'Secret Hire: Laptop')) FROM notices
             UNION ALL
             SELECT '{workspace}', 'work_digest', 'email', 'operator', 'digest', 'sent', now(), jsonb_build_object(
                 'event', 'work_digest', 'lines', '[
                     {{"title": "Review access", "overdue": true, "leaver": false}},
                     {{"title": "Secret Hire", "overdue": true, "leaver": true}},
                     {{"title": "Secret Hire", "overdue": false, "leaver": false, "newHire": true}},
                     {{"title": "Secret Hire", "overdue": true}}]'::jsonb, 'updates', jsonb_agg(jsonb_build_object('text', head || ' for Secret Hire: Laptop',
                     'linkPath', link, 'said', jsonb_build_object('key', 'k', 'title', 'Secret Hire: Laptop')))) FROM notices)
         INSERT INTO notification_digest_items (workspace_id, member_id, category, dedupe_key, title, link_path, said)
         SELECT '{workspace}', 'operator', 'due_reminders', kind || id, head || ' for Secret Hire: Laptop', link,
             jsonb_build_object('key', 'k', 'title', 'Secret Hire: Laptop') FROM notices"#
    )))
    .execute(&pool)
    .await
    .unwrap();
    let (status, erased) = send_json(
        &app,
        Method::POST,
        &format!("/api/data-subject-requests/{dsr_id}/erasure/execute"),
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "erase-without-account",
            "targets": [
                { "evidenceClass": "people_records", "recordId": format!("person:{person}") },
                { "evidenceClass": "people_records", "recordId": "okta_admin:o1" },
                { "evidenceClass": "people_records", "recordId": format!("entra_admin:{entra_admin}") },
            ],
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{erased}");
    assert_eq!(erased["tombstones"].as_array().unwrap().len(), 3);
    let left: i64 = sqlx::query_scalar(
        "SELECT (SELECT count(*) FROM people_source_accounts WHERE workspace_id = $1 AND erased_person_id IS NULL)
              + (SELECT count(*) FROM system_accounts WHERE workspace_id = $1 AND erased_person_id IS NULL)
              -- That somebody had high access stays, without who it was.
              + (SELECT 3 - count(*) FROM system_account_history
                 WHERE workspace_id = $1 AND account IS NULL AND email IS NULL AND roles = '{}' AND reach = 'high')
              + (SELECT count(*) FROM system_account_history
                 WHERE workspace_id = $1 AND account_key = 'closed' AND account <> 'namesake')
              -- What may be the later holder's keeps its history too.
              + (SELECT 2 - count(*) FROM system_account_history
                 WHERE workspace_id = $1 AND account_key IN ('open', 'early') AND account IS NOT NULL
                   AND erased_person_id IS NULL)
              + (SELECT 1 - count(*) FROM system_account_history
                 WHERE workspace_id = $1 AND account = 'namesake' AND erased_person_id IS NULL)
              + (SELECT count(*) FROM okta_admin_accounts WHERE workspace_id = $1)
              + (SELECT count(*) FROM entra_admin_accounts WHERE workspace_id = $1)
              + (SELECT count(*) FROM policy_distribution_requests
                 WHERE workspace_id = $1 AND (response_json::text ILIKE '%secret%'
                     OR response_json #>> '{person,groups,0,name}' IS DISTINCT FROM 'Group'))
              + (SELECT count(*) FROM access_events
                 WHERE workspace_id = $1 AND person_change::text LIKE '%Secret%')",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(left, 5);
    // Which were kept is said as People says it. The one the source made after the last day is known to
    // be somebody else's, so nobody has to decide about it.
    let request_path = format!("/api/data-subject-requests/{dsr_id}");
    let (status, request) = send_json(&app, Method::GET, &request_path, &operator, None).await;
    assert_eq!(status, StatusCode::OK, "{request}");
    let mut kept: Vec<_> = request["request"]["erasureKeptAccounts"]
        .as_array()
        .unwrap()
        .iter()
        .map(|account| format!("{} {}", account["provider"], account["state"]).replace('"', ""))
        .collect();
    kept.sort();
    assert_eq!(
        kept,
        [
            "aws unlisted",
            "okta closed",
            "sentry unlisted",
            "sentry unlisted",
            "sentry unlisted",
            "slack closed",
            "slack closed",
            "slack open",
            "slack unlisted"
        ],
        "{request}"
    );
    assert_eq!(request["request"]["erasureKeptCount"], 7, "{request}");
    // An administrator removes one that has closed, unless a legal hold covers it; an open one stays.
    let kept_id = |state: &str| {
        request["request"]["erasureKeptAccounts"]
            .as_array()
            .unwrap()
            .iter()
            .find(|account| account["provider"] == "slack" && account["state"] == state)
            .unwrap()["id"]
            .clone()
    };
    // The closed account was renamed since. Others had it too: a person People knows, a linked member,
    // the later holder of the address after their first day, somebody new after a gap, and somebody
    // unknown before. Another account was linked to a member since, and People names the directory's.
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
        "UPDATE system_accounts SET account = 'hire.last', email = 'last@example.test',
                 last_listed_at = now() + interval '28 hours'
             WHERE workspace_id = '{workspace}' AND account_key = 'early';
         INSERT INTO system_account_reads (workspace_id, provider, scope, read_at)
             VALUES ('{workspace}', 'slack', repeat('0', 64), now() + interval '35 hours');
         UPDATE system_account_history SET linked_members = '{{operator}}'
             WHERE workspace_id = '{workspace}' AND account_key = 'open';
         UPDATE system_accounts SET linked_members = '{{operator}}'
             WHERE workspace_id = '{workspace}' AND account_key = 'open';
         UPDATE policy_directory_people SET external_ref = 'okta:undated'
             WHERE workspace_id = '{workspace}' AND display_name = 'New Holder';
         INSERT INTO system_account_history (workspace_id, provider, scope, account_key, account, email, linked_members,
                 roles, reach, blocked, first_read_at, last_read_at)
             SELECT '{workspace}', 'slack', repeat('0', 64), 'early', account, email,
                    CASE account WHEN 'hire.linked' THEN '{{operator}}'::text[] ELSE '{{}}' END, '{{admin}}', 'high', false,
                    now() + since, now() + since
             FROM (VALUES ('hire.last', 'gone.before@example.test', interval '-9 days'),
                          ('hire.last', 'namesake@example.test', interval '-7 days'),
                          ('hire.middle', 'secret.hire@example.test', interval '26 hours'),
                          ('hire.last', 'middle@example.test', interval '27 hours'),
                          ('hire.last', 'last@example.test', interval '28 hours'),
                          ('hire.linked', 'secret.hire@example.test', interval '30 hours'),
                          ('somebody.new', 'contractor@example.test', interval '40 hours'),
                          ('hire.later', 'secret.hire@example.test', interval '6 days')) AS renamed(account, email, since);"
    )))
    .execute(&pool)
    .await
    .unwrap();
    // A hold that is just being placed counts: the removal waits for it.
    let mut placing = pool.begin().await.unwrap();
    sqlx::query(
        "SELECT pg_advisory_xact_lock_shared(
             hashtextextended('evidence-retention-lifecycle:' || $1 || ':people_records', 0))",
    )
    .bind(&workspace)
    .execute(&mut *placing)
    .await
    .unwrap();
    let hold: i64 = sqlx::query_scalar(
        "INSERT INTO evidence_legal_holds (workspace_id, evidence_class, title, reason, placed_by_member_id, request_id)
         VALUES ($1, 'people_records', 'Synthetic hold', 'Synthetic hold', 'operator', 'kept-hold') RETURNING id",
    )
    .bind(&workspace)
    .fetch_one(&mut *placing)
    .await
    .unwrap();
    let placed = tokio::spawn(async move {
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
        placing.commit().await.unwrap();
    });
    let mut left = Value::Null;
    for (account, expected, answer) in [
        (kept_id("closed"), StatusCode::CONFLICT, "legal_hold_active"),
        (kept_id("open"), StatusCode::CONFLICT, "kept_account_open"),
        (kept_id("closed"), StatusCode::OK, ""),
        (kept_id("closed"), StatusCode::NOT_FOUND, "not_found"),
        // Exactly the chosen entries go, each on its own or several at once.
        (
            json!(["middle@example.test", "last@example.test"]),
            StatusCode::OK,
            "",
        ),
        (json!(["hire.paused"]), StatusCode::OK, ""),
        (json!(["pause.second"]), StatusCode::OK, ""),
    ] {
        if expected == StatusCode::OK {
            sqlx::query(
                "UPDATE evidence_legal_holds
                 SET released_at = now(), released_by_member_id = 'operator', release_reason = 'Synthetic release'
                 WHERE workspace_id = $1 AND id = $2 AND released_at IS NULL",
            )
            .bind(&workspace)
            .bind(hold)
            .execute(&pool)
            .await
            .unwrap();
        }
        let ids: Vec<Value> = match &account {
            Value::Array(names) => left
                .as_array()
                .unwrap()
                .iter()
                .filter(|row| names.contains(&row["email"]) || names.contains(&row["account"]))
                .map(|row| row["id"].clone())
                .collect(),
            id => vec![id.clone()],
        };
        let body = json!({ "workspaceId": workspace, "memberId": "operator", "accountIds": ids });
        let path = format!("{request_path}/erasure/kept-accounts/remove");
        let (status, removed) = send_json(&app, Method::POST, &path, &operator, Some(body)).await;
        assert_eq!(status, expected, "{removed}");
        if status == StatusCode::OK {
            left = removed["request"]["erasureKeptAccounts"].clone();
        } else {
            assert_eq!(removed["error"], answer, "{removed}");
        }
    }
    placed.await.unwrap();
    let left: Vec<_> = left
        .as_array()
        .unwrap()
        .iter()
        .map(|row| format!("{} {}", row["account"], row["state"]).replace('"', ""))
        .collect();
    // What is left of an account goes on saying what was known before the later entries went.
    assert_eq!(
        left,
        [
            "hire.added unlisted",
            "pause.first unlisted",
            "hire.middle closed",
            "hire.last closed",
            "second closed",
            "hire.late open"
        ]
    );
    // Another request that kept the same accounts says so too, although the removals were the first one's.
    let (status, second) = send_json(
        &app,
        Method::POST,
        "/api/data-subject-requests",
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "kept-second-dsr",
            "receivedOn": "2026-01-10",
            "intakeChannel": "email",
            "processingRole": "controller",
            "requesterType": "employee",
            "requestTypes": ["erasure"],
            "summary": "Erase another former employee",
            "ownerMemberId": "operator",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{second}");
    let second = second["request"]["id"].as_str().unwrap().to_owned();
    sqlx::query(
        "INSERT INTO dsr_erasure_runs (workspace_id, dsr_id, actor_member_id, request_id, request_digest, response)
         SELECT workspace_id, $3, actor_member_id, request_id, request_digest, jsonb_build_object('sharedAccounts',
                jsonb_path_query_array(response, '$.sharedAccounts[*] ? (!exists(@.left))'))
         FROM dsr_erasure_runs WHERE workspace_id = $1 AND dsr_id = $2 AND response ? 'sharedAccounts'",
    )
    .bind(&workspace)
    .bind(dsr_id.parse::<i64>().unwrap())
    .bind(second.parse::<i64>().unwrap())
    .execute(&pool)
    .await
    .unwrap();
    let second_path = format!("/api/data-subject-requests/{second}");
    // Once a read has closed the entry itself, only the request the removal belonged to keeps its own answer.
    for (path, closed, expected) in [
        (&second_path, false, "unlisted"),
        (&second_path, true, "closed"),
        (&request_path, true, "unlisted"),
    ] {
        sqlx::query(
            "UPDATE system_account_history
             SET unlisted_since = last_read_at + interval '1 hour', closed_at = last_read_at + interval '2 hours'
             WHERE workspace_id = $1 AND account = 'pause.first' AND $2",
        )
        .bind(&workspace)
        .bind(closed)
        .execute(&pool)
        .await
        .unwrap();
        let (status, shown) = send_json(&app, Method::GET, path, &operator, None).await;
        assert_eq!(status, StatusCode::OK, "{shown}");
        let paused: Vec<_> = shown["request"]["erasureKeptAccounts"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|row| row["provider"] == "sentry")
            .map(|row| (row["account"].clone(), row["state"].clone()))
            .collect();
        assert_eq!(paused, [(json!("pause.first"), json!(expected))]);
    }
    let others: Vec<String> = sqlx::query_scalar(
        "SELECT email FROM system_account_history
         WHERE workspace_id = $1 AND account_key = 'early' ORDER BY first_read_at",
    )
    .bind(&workspace)
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(
        others,
        [
            "gone.before@example.test",
            "namesake@example.test",
            "secret.hire@example.test",
            "secret.hire@example.test",
            "contractor@example.test",
            "secret.hire@example.test",
        ]
    );
    // The notices stay under the entry's number, and the namesake's are untouched.
    let named: Vec<(i64, i64)> = sqlx::query_as(
        "SELECT count(*) FILTER (WHERE stored LIKE '%Secret Hire%'),
                count(*) FILTER (WHERE stored LIKE '%Person ' || $2::bigint || '%')
         FROM (SELECT 1 AS place, event::text AS stored FROM notification_events event WHERE workspace_id = $1
               UNION ALL SELECT 2, item::text FROM in_app_notifications item WHERE workspace_id = $1
               UNION ALL SELECT 3, item::text FROM notification_digest_items item WHERE workspace_id = $1
               UNION ALL SELECT 4, mail::text FROM notification_deliveries mail
                         WHERE workspace_id = $1 AND event <> 'work_digest'
               UNION ALL SELECT 5, jsonb_array_elements(message->'updates')::text FROM notification_deliveries
                         WHERE workspace_id = $1 AND event = 'work_digest') kept
         GROUP BY place ORDER BY place",
    )
    .bind(&workspace)
    .bind(person)
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(named, [(1, 2); 5]);
    // A summary's lines have no ID, so all that name a leaver or a new hire become general.
    let lines: Value = sqlx::query_scalar(
        "SELECT jsonb_path_query_array(message, '$.lines[*].title') FROM notification_deliveries
         WHERE workspace_id = $1 AND event = 'work_digest'",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(
        lines,
        json!([
            "Review access",
            "Offboarding is overdue",
            "A new hire step is due soon",
            "Overdue item",
        ])
    );

    // The entries in People stay for the records that point at them, without their details, and an HR
    // system that still lists them does not fill them again. A member whose erasure left the entry as
    // it was keeps it through every read, and a manager can finish that erasure once the hold ends.
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
        "DELETE FROM people_sources WHERE workspace_id = '{workspace}';
         INSERT INTO workspace_member_profiles (workspace_id, member_id, created_at, deactivated_at, tombstoned_at)
             VALUES ('{workspace}', 'skipped', now() - interval '9 days', now() - interval '5 days', now() - interval '1 day');
         UPDATE policy_directory_people SET display_name = 'Secret Skipped', email = 'skipped-1@example.test', external_ref = 'hibob:h1'
             WHERE workspace_id = '{workspace}' AND member_id = 'skipped';"
    )))
    .execute(&pool)
    .await
    .unwrap();
    let skipped_id: i64 = sqlx::query_scalar(
        "SELECT id FROM policy_directory_people WHERE workspace_id = $1 AND member_id = 'skipped'",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    // HiBob's last run read them and one person who is not in People, and misses a third.
    sqlx::query(
        "INSERT INTO hibob_runs (workspace_id, scope_id, trigger, started_at, finished_at, outcome, complete, check_id, receipt)
         VALUES ($1, 'SERVICE-1', 'scheduled', now(), now(), 'insufficient_evidence', true, 'hibob-1', $2)",
    )
    .bind(&workspace)
    .bind(json!({ "inputs": {
        "peopleError": null,
        "people": [
            { "id": "h1", "email": "Former@example.test" },
            { "id": "h6", "email": "former@example.test", "lifecycleStatus": "Terminated" },
            { "id": "h5", "email": "skipped-1@example.test", "lifecycleStatus": "Employed" },
            { "id": "h2", "email": "present@example.test", "lifecycleStatus": "Employed" },
            { "id": "h4", "email": "left@example.test", "lifecycleStatus": "Terminated" },
        ],
        "noLongerShown": [{ "id": "h3", "email": "missing@example.test" }],
    } }))
    .execute(&pool)
    .await
    .unwrap();
    let hibob_erased = "SELECT COALESCE(array_agg(person_id ORDER BY person_id), '{}')
                        FROM hibob_erased_people WHERE workspace_id = $1";
    let hold = "INSERT INTO evidence_legal_holds
                    (workspace_id, evidence_class, record_id, title, reason, placed_by_member_id, request_id)
                VALUES ($1, 'people_records', 'member:skipped', 'Hold', 'Case', 'operator', 'hold-1')";
    let release = "UPDATE evidence_legal_holds
                   SET released_at = now(), released_by_member_id = 'operator', release_reason = 'Closed'
                   WHERE workspace_id = $1";
    for (step, change, erasure, skipped) in [
        ("held", hold, StatusCode::CONFLICT, "Secret Skipped"),
        ("released", release, StatusCode::OK, "skipped"),
    ] {
        sqlx::query(change)
            .bind(&workspace)
            .execute(&pool)
            .await
            .unwrap();
        let (status, finished) = send_json(
            &app,
            Method::POST,
            &format!("/api/data-subject-requests/{dsr_id}/erasure/execute"),
            &operator,
            Some(json!({
                "workspaceId": workspace,
                "memberId": "operator",
                "requestId": format!("finish-{step}"),
                "targets": [{ "evidenceClass": "people_records", "recordId": format!("person:{skipped_id}") }],
            })),
        )
        .await;
        assert_eq!(status, erasure, "{finished}");
        let people: Vec<Value> = ["erased-1", "hire-1"]
            .iter()
            .map(|id| {
                json!({
                    "id": id, "status": "active", "sourceStatus": "Active",
                    "startDate": null, "endDate": null, "managerId": null, "title": null,
                    "workEmail": format!("{id}@example.test"), "department": "Secret Team",
                })
            })
            .collect();
        sqlx::query(
            "INSERT INTO hr_rosters (workspace_id, provider, as_of, complete, roster)
             VALUES ($1, 'bamboohr', statement_timestamp(), true, $2)
             ON CONFLICT (workspace_id, provider) DO UPDATE SET roster = EXCLUDED.roster",
        )
        .bind(&workspace)
        .bind(json!({ "asOf": Utc::now().to_rfc3339(), "complete": true, "people": people }))
        .execute(&pool)
        .await
        .unwrap();
        let (status, synced) = send_json(
            &app,
            Method::POST,
            "/api/program/policy-audience/people/sync",
            &operator,
            Some(json!({
                "workspaceId": workspace, "memberId": "operator", "requestId": format!("sync-{step}"),
            })),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{synced}");
        assert_eq!(synced["hrProvider"], "bamboohr", "{synced}");
        let entries: Vec<(String, bool)> = sqlx::query_as(
            "SELECT display_name, email IS NULL AND department IS NULL
             FROM policy_directory_people
             WHERE workspace_id = $1 AND member_id IS DISTINCT FROM 'operator' ORDER BY id",
        )
        .bind(&workspace)
        .fetch_all(&pool)
        .await
        .unwrap();
        assert_eq!(
            entries,
            [
                ("erased-person".to_owned(), true),
                (format!("Person {person}"), true),
                ("New Holder".to_owned(), false),
                ("Secret Hire".to_owned(), false),
                (skipped.to_owned(), skipped == "skipped"),
            ],
            "{step}"
        );
        // Later HiBob runs do not carry an erased person over, under any ID they had; nobody else is
        // taken off with them.
        let forgotten: Vec<String> = sqlx::query_scalar(hibob_erased)
            .bind(&workspace)
            .fetch_one(&pool)
            .await
            .unwrap();
        let expected: &[&str] = if skipped == "skipped" {
            &["h1", "h5", "h6"]
        } else {
            &[]
        };
        assert_eq!(forgotten, expected, "{step}");
    }

    // Erasing HiBob's roster settles whom its last run missed or read as having left. Somebody who
    // still works there stays expected, or a later leave of theirs would go unnoticed.
    sqlx::query(
        "INSERT INTO hr_rosters (workspace_id, provider, as_of, complete, roster)
         VALUES ($1, 'hibob', statement_timestamp(), false, '{\"people\": []}')",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();
    let (status, erased) = send_json(
        &app,
        Method::POST,
        &format!("/api/data-subject-requests/{dsr_id}/erasure/execute"),
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "erase-hibob-roster",
            "targets": [{ "evidenceClass": "people_records", "recordId": "hr_roster:hibob" }],
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{erased}");
    let forgotten: Vec<String> = sqlx::query_scalar(hibob_erased)
        .bind(&workspace)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(forgotten, ["h1", "h3", "h4", "h5", "h6"]);

    // An HR run that read before its roster was erased is refused, or it would bring the erased
    // people back; one that reads afterwards is recorded.
    use open_compliance_connectors::{connector_contract::Provider, hr_roster};
    let read_before = Utc::now();
    let (status, erased) = send_json(
        &app,
        Method::POST,
        &format!("/api/data-subject-requests/{dsr_id}/erasure/execute"),
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "erase-roster",
            "targets": [{ "evidenceClass": "people_records", "recordId": "hr_roster:bamboohr" }],
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{erased}");
    for (started_at, recorded) in [(read_before, false), (Utc::now(), true)] {
        let mut tx = pool.begin().await.unwrap();
        let roster = hr_roster::Roster {
            as_of: Utc::now(),
            complete: true,
            people: Vec::new(),
            sources: Vec::new(),
            conflicts: Vec::new(),
        };
        let answer = hr_roster::record_unless_erased(
            &mut tx,
            &workspace,
            Provider::Bamboohr,
            &roster,
            started_at,
        )
        .await
        .unwrap();
        assert_eq!(answer, recorded);
    }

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

    // Once the request is anonymised, it no longer shows the address through the accounts.
    sqlx::query(
        "UPDATE data_subject_requests
         SET closed_at = now(), outcome = 'fulfilled', responded_on = current_date,
             effective_due_on_at_close = current_date, closed_by_member_id = 'operator',
             anonymised_at = now(), anonymised_by_member_id = 'operator'
         WHERE workspace_id = $1 AND id = $2",
    )
    .bind(&workspace)
    .bind(dsr_id.parse::<i64>().unwrap())
    .execute(&pool)
    .await
    .unwrap();
    let (status, request) = send_json(&app, Method::GET, &request_path, &operator, None).await;
    assert_eq!(status, StatusCode::OK, "{request}");
    assert_eq!(
        request["request"]["erasureKeptAccounts"],
        json!([]),
        "{request}"
    );
    assert_eq!(request["request"]["erasureKeptCount"], 0, "{request}");
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL"]
async fn people_joins_and_training_snapshots_retention_legal_holds_and_dsr_erasure() {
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
        let count: i64 = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
            "SELECT count(*) FROM {table} WHERE workspace_id = $1"
        )))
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
        let count: i64 = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
            "SELECT count(*) FROM {table} WHERE workspace_id = $1"
        )))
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
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn privacy_only_compliance_manager_cannot_erase_unreadable_activity_or_people_records() {
    let pool = test_pool().await;
    let (_dir, store, app) = build_signed_app(pool.clone());
    let workspace = access::random_token().unwrap();

    let full_op = sign_in_as(&pool, &app, &workspace, "full-op", Role::Operator, &[]).await;
    let privacy_mgr = sign_in_as(
        &pool,
        &app,
        &workspace,
        "privacy-mgr",
        Role::Operator,
        &[Preset::ComplianceManager],
    )
    .await;

    // Seed an activity event, a deactivated member profile, an active member, an uploaded
    // document, and a connector check receipt.
    let activity_id: i64 = sqlx::query_scalar(
        "SELECT id FROM access_events
         WHERE workspace_id = $1
         ORDER BY id ASC
         LIMIT 1",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    let activity_rec_id = activity_id.to_string();

    sqlx::query(
        "INSERT INTO workspace_member_profiles
             (workspace_id, member_id, display_name, contact_email, deactivated_at)
         VALUES ($1, 'former-staff', 'Former Staff', 'former.staff@example.test', '2026-01-05T00:00:00Z')",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();

    crate::members::codes::issue_code(&pool, &workspace, "active-staff", Role::Participant, None)
        .await
        .unwrap();

    let doc_bytes = format!("%PDF-1.7 dsr scope doc {workspace}").into_bytes();
    let doc_id = upload_document(
        &app,
        &workspace,
        "privacy-mgr",
        &privacy_mgr,
        "dsr-scope-doc",
        "ScopeDoc",
        "scope.pdf",
        "application/pdf",
        &doc_bytes,
    )
    .await;
    insert_check_with_observation(
        &pool,
        &workspace,
        "chk-dsr-scope",
        "2026-01-10T12:00:00Z",
        "Readable connector receipt",
    )
    .await;

    let (st, dsr) = send_json(
        &app,
        Method::POST,
        "/api/data-subject-requests",
        &privacy_mgr,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "privacy-mgr",
            "requestId": "dsr-scope-create",
            "receivedOn": "2026-01-10",
            "intakeChannel": "email",
            "processingRole": "controller",
            "requesterType": "employee",
            "requestTypes": ["erasure"],
            "summary": "Scope check for DSR erasure",
            "ownerMemberId": "privacy-mgr",
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{dsr}");
    let dsr_id = dsr["request"]["id"].as_str().unwrap().to_owned();

    // 1. ComplianceManager (Privacy, no WorkspaceAdministration) is refused 403 role_not_allowed
    //    for activity_log and people_records (both deactivated member and active member with basis).
    let (st, act_refused) = send_json(
        &app,
        Method::POST,
        &format!("/api/data-subject-requests/{dsr_id}/erasure/execute"),
        &privacy_mgr,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "privacy-mgr",
            "requestId": "exec-cm-activity-denied",
            "targets": [
                { "evidenceClass": "activity_log", "recordId": activity_rec_id }
            ],
        })),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN, "{act_refused}");
    assert_eq!(act_refused["error"], "role_not_allowed", "{act_refused}");

    let (st, member_refused) = send_json(
        &app,
        Method::POST,
        &format!("/api/data-subject-requests/{dsr_id}/erasure/execute"),
        &privacy_mgr,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "privacy-mgr",
            "requestId": "exec-cm-member-denied",
            "targets": [
                { "evidenceClass": "people_records", "recordId": "member:former-staff" }
            ],
        })),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN, "{member_refused}");
    assert_eq!(
        member_refused["error"], "role_not_allowed",
        "{member_refused}"
    );

    let (st, active_member_refused) = send_json(
        &app,
        Method::POST,
        &format!("/api/data-subject-requests/{dsr_id}/erasure/execute"),
        &privacy_mgr,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "privacy-mgr",
            "requestId": "exec-cm-active-member-denied",
            "targets": [
                { "evidenceClass": "people_records", "recordId": "member:active-staff" }
            ],
            "retainedLegalBases": [
                {
                    "evidenceClass": "people_records",
                    "recordId": "member:active-staff",
                    "legalBasis": "GDPR Art. 17(3)(b)",
                }
            ],
        })),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN, "{active_member_refused}");
    assert_eq!(
        active_member_refused["error"], "role_not_allowed",
        "{active_member_refused}"
    );

    // 2. Mixed batch with one readable target and one unreadable target fails atomically with 403
    //    and leaves the uploaded document intact.
    let (st, mixed_refused) = send_json(
        &app,
        Method::POST,
        &format!("/api/data-subject-requests/{dsr_id}/erasure/execute"),
        &privacy_mgr,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "privacy-mgr",
            "requestId": "exec-cm-mixed-denied",
            "targets": [
                { "evidenceClass": "uploaded_documents", "recordId": format!("{doc_id}:v1") },
                { "evidenceClass": "activity_log", "recordId": activity_rec_id }
            ],
        })),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN, "{mixed_refused}");
    assert_eq!(
        mixed_refused["error"], "role_not_allowed",
        "{mixed_refused}"
    );
    assert!(store.read(&sha256_hex_bytes(&doc_bytes)).await.is_ok());

    let act_still_exists: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM access_events WHERE workspace_id = $1 AND id = $2)",
    )
    .bind(&workspace)
    .bind(activity_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(act_still_exists, "activity event must remain intact");

    let member_tombstoned: Option<DateTime<Utc>> = sqlx::query_scalar(
        "SELECT tombstoned_at FROM workspace_member_profiles
         WHERE workspace_id = $1 AND member_id = 'former-staff'",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(
        member_tombstoned.is_none(),
        "deactivated member profile must remain intact"
    );

    // 3. ComplianceManager CAN erase readable targets (uploaded_documents & connector_receipts).
    let (st, readable_ok) = send_json(
        &app,
        Method::POST,
        &format!("/api/data-subject-requests/{dsr_id}/erasure/execute"),
        &privacy_mgr,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "privacy-mgr",
            "requestId": "exec-cm-readable-ok",
            "targets": [
                { "evidenceClass": "uploaded_documents", "recordId": format!("{doc_id}:v1") },
                { "evidenceClass": "connector_receipts", "recordId": "chk-dsr-scope" }
            ],
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{readable_ok}");
    assert_eq!(readable_ok["tombstones"].as_array().unwrap().len(), 2);

    // 4. Operator holding both Administrator + ComplianceManager CAN erase activity_log & member.
    let (st, admin_ok) = send_json(
        &app,
        Method::POST,
        &format!("/api/data-subject-requests/{dsr_id}/erasure/execute"),
        &full_op,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "full-op",
            "requestId": "exec-full-op-ok",
            "targets": [
                { "evidenceClass": "activity_log", "recordId": activity_rec_id },
                { "evidenceClass": "people_records", "recordId": "member:former-staff" }
            ],
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{admin_ok}");
    assert_eq!(admin_ok["tombstones"].as_array().unwrap().len(), 2);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn vendor_contacts_are_erased_across_history_and_retained_individually() {
    let pool = test_pool().await;
    let (_dir, _store, app) = build_signed_app(pool.clone());
    let workspace = access::random_token().unwrap();
    let operator = sign_in_as(&pool, &app, &workspace, "operator", Role::Operator, &[]).await;
    let mut body = json!({
        "workspaceId":workspace,"memberId":"operator","requestId":"vendor-new",
        "name":"Hosting","service":"Hosting","country":"Canada","ownerMemberId":"operator",
        "dataShared":"none","processingRole":"none",
        "contacts":[{"name":"Alex","email":"alex@example.invalid"},{"name":"Sam","phone":"123"}]
    });
    let (status, created) = send_json(
        &app,
        Method::POST,
        "/api/vendors",
        &operator,
        Some(body.clone()),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let vendor = &created["vendor"];
    let id = vendor["id"].as_str().unwrap();
    let path = format!("/api/vendors/{id}");
    let target = &vendor["contacts"][0]["recordId"];
    let other = &vendor["contacts"][1]["recordId"];
    assert_ne!(target, other);
    body["requestId"] = json!("vendor-reorder");
    body["expectedRevision"] = json!(1);
    body["contacts"].as_array_mut().unwrap().reverse();
    let (status, edited) = send_json(
        &app,
        Method::POST,
        &format!("{path}/revisions"),
        &operator,
        Some(body.clone()),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{edited}");
    assert_eq!(&edited["vendor"]["contacts"][1]["recordId"], target);

    let (status, dsr) = send_json(
        &app,
        Method::POST,
        "/api/data-subject-requests",
        &operator,
        Some(json!({
            "workspaceId": workspace,"memberId":"operator","requestId":"vendor-dsr",
            "receivedOn":"2026-03-10","intakeChannel":"email","processingRole":"controller",
            "requesterType":"employee","requestTypes":["erasure"],"summary":"Erase vendor contact",
            "ownerMemberId":"operator"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{dsr}");
    let dsr_id = dsr["request"]["id"].as_str().unwrap();
    let (status, erased) = send_json(
        &app,
        Method::POST,
        &format!("/api/data-subject-requests/{dsr_id}/erasure/execute"),
        &operator,
        Some(json!({
            "workspaceId":workspace,"memberId":"operator","requestId":"erase-contact",
            "targets":[{"evidenceClass":"people_records","recordId":target}]
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{erased}");
    assert_eq!(&erased["tombstones"][0]["recordId"], target);
    for url in [
        "/api/vendors".to_owned(),
        path.clone(),
        format!("{path}/revisions"),
    ] {
        let (status, result) = send_json(&app, Method::GET, &url, &operator, None).await;
        assert_eq!(status, StatusCode::OK, "{result}");
        assert!(!result.to_string().contains("alex@example.invalid"));
        assert!(result.to_string().contains("Sam"));
    }

    // A live contact that predates the rule by more than its entire window stays live.
    sqlx::query(
        "UPDATE vendor_contacts SET recorded_at = statement_timestamp() - interval '120 days'
         WHERE workspace_id = $1",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();
    let rule = |days: i32| {
        json!({
            "workspaceId":workspace,"memberId":"operator","retentionDays":days
        })
    };
    let rules_path = "/api/retention/rules/people_records";
    let (status, result) =
        send_json(&app, Method::PUT, rules_path, &operator, Some(rule(90))).await;
    assert_eq!(status, StatusCode::OK, "{result}");
    let run = |request: &str| {
        json!({
            "workspaceId":workspace,"memberId":"operator","requestId":request,
            "evidenceClass":"people_records"
        })
    };
    let (status, result) = send_json(
        &app,
        Method::POST,
        "/api/retention/run",
        &operator,
        Some(run("live-contact")),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{result}");
    assert_eq!(result["deletedCount"], 0);
    assert_contact_clock(&pool, &workspace, None).await;

    // Offboarding starts the clock at the transition, even with a backdated end date.
    let (status, ended) = send_json(
        &app,
        Method::POST,
        &format!("{path}/offboarding"),
        &operator,
        Some(json!({
            "workspaceId": workspace, "memberId":"operator", "requestId":"end-contact",
            "expectedRevision":2, "endedOn":"2025-01-01","dataDisposition":"deleted",
            "confirmation":"Deletion confirmed"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{ended}");
    assert_contact_clock(&pool, &workspace, Some(90)).await;
    let (status, reopened) = send_json(
        &app,
        Method::POST,
        &format!("{path}/reopen"),
        &operator,
        Some(json!({
            "workspaceId": workspace, "memberId":"operator","requestId":"reopen-contact",
            "expectedRevision":3,"reason":"Renewed contract"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{reopened}");
    assert_eq!(&reopened["vendor"]["contacts"][0]["recordId"], other);
    assert_contact_clock(&pool, &workspace, None).await;

    let revisions = format!("{path}/revisions");
    for (revision, contacts, days) in [
        (4, json!([]), Some(90)),
        (5, json!([{"name":"Sam","phone":"123"}]), None),
        (6, json!([]), Some(90)),
    ] {
        body["requestId"] = json!(format!("contact-list-{revision}"));
        body["expectedRevision"] = json!(revision);
        body["contacts"] = contacts;
        let (status, result) = send_json(
            &app,
            Method::POST,
            &revisions,
            &operator,
            Some(body.clone()),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{result}");
        if days.is_none() {
            assert_eq!(&result["vendor"]["contacts"][0]["recordId"], other);
        }
        assert_contact_clock(&pool, &workspace, days).await;
    }

    // Shortening the rule makes a contact removed 60 days ago eligible.
    sqlx::query(
        "UPDATE vendor_contacts SET inactive_at = statement_timestamp() - interval '60 days'
         WHERE workspace_id = $1",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();
    let (status, result) =
        send_json(&app, Method::PUT, rules_path, &operator, Some(rule(30))).await;
    assert_eq!(status, StatusCode::OK, "{result}");
    let (status, result) = send_json(
        &app,
        Method::POST,
        "/api/retention/run",
        &operator,
        Some(run("expire-contact")),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{result}");
    assert_eq!(&result["tombstones"][0]["recordId"], other);
    let (status, detail) = send_json(&app, Method::GET, &path, &operator, None).await;
    assert_eq!(status, StatusCode::OK, "{detail}");
    assert_eq!(detail["vendor"]["contacts"], json!([]));
    let history = detail["revisions"].as_array().unwrap();
    assert_eq!(history.len(), 7);
    assert!(
        history
            .iter()
            .all(|revision| revision["contacts"] == json!([]))
    );
}

async fn assert_contact_clock(pool: &PgPool, workspace: &str, days: Option<i32>) {
    let valid: bool = sqlx::query_scalar(
        "SELECT CASE WHEN $2::integer IS NULL THEN inactive_at IS NULL AND retention_due_at IS NULL
                ELSE inactive_at > statement_timestamp() - interval '1 day'
                    AND retention_due_at = inactive_at + make_interval(days => $2)
                END FROM vendor_contacts WHERE workspace_id = $1",
    )
    .bind(workspace)
    .bind(days)
    .fetch_one(pool)
    .await
    .unwrap();
    assert!(valid, "expected contact retention window {days:?}");
}

/// Reconciles the Google Workspace accounts a complete sync listed at `at`: provider ID, primary
/// email, full name.
async fn sync_inventory_accounts(
    pool: &PgPool,
    workspace: &str,
    at: DateTime<Utc>,
    accounts: &[(&str, &str, &str)],
) {
    use open_compliance_connectors::{
        asset_inventory::{self, Kind, Observed, Source},
        connector_contract::Provider,
    };
    let listing: Vec<Observed> = accounts
        .iter()
        .map(|(id, email, full_name)| Observed {
            provider_id: (*id).into(),
            name: (*email).into(),
            details: json!({ "fullName": full_name, "orgUnit": "/Sales" })
                .as_object()
                .cloned()
                .unwrap(),
        })
        .collect();
    let mut tx = pool.begin().await.unwrap();
    asset_inventory::reconcile(
        &mut tx,
        workspace,
        Source {
            provider: Provider::GoogleWorkspace,
            source: "C1",
            kind: Kind::Account,
        },
        at,
        Some(&listing),
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();
}

/// How many rows of the asset inventory, or entries of its history, still name `text`.
async fn inventory_rows_naming(pool: &PgPool, workspace: &str, text: &str) -> (i64, i64) {
    sqlx::query_as(
        "SELECT
             (SELECT count(*) FROM assets
              WHERE workspace_id = $1 AND (name ILIKE '%' || $2 || '%'
                                           OR details::text ILIKE '%' || $2 || '%')),
             (SELECT count(*) FROM asset_events
              WHERE workspace_id = $1 AND (before::text ILIKE '%' || $2 || '%'
                                           OR after::text ILIKE '%' || $2 || '%'))",
    )
    .bind(workspace)
    .bind(text)
    .fetch_one(pool)
    .await
    .unwrap()
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn inventory_accounts_are_people_records_that_retention_and_erasure_delete() {
    let pool = test_pool().await;
    let (_dir, _store, app) = build_signed_app(pool.clone());
    let workspace = access::random_token().unwrap();
    let operator = sign_in_as(&pool, &app, &workspace, "operator", Role::Operator, &[]).await;

    // Jane left 40 days ago: the last sync that listed her ran then. Omar is listed today, under
    // a new name, so his history repeats both names.
    let now = Utc::now();
    sync_inventory_accounts(
        &pool,
        &workspace,
        now - chrono::Duration::days(40),
        &[
            ("u-jane", "jane@northwind.example", "Jane Doe"),
            ("u-omar", "omar@northwind.example", "Omar Ali"),
        ],
    )
    .await;
    sync_inventory_accounts(
        &pool,
        &workspace,
        now,
        &[("u-omar", "omar@northwind.example", "Omar Ali-Khan")],
    )
    .await;
    // A device is not a people record.
    {
        use open_compliance_connectors::{
            asset_inventory::{self, Kind, Observed, Source},
            connector_contract::Provider,
        };
        let mut tx = pool.begin().await.unwrap();
        asset_inventory::reconcile(
            &mut tx,
            &workspace,
            Source {
                provider: Provider::Fleet,
                source: "",
                kind: Kind::Device,
            },
            now - chrono::Duration::days(40),
            Some(&[Observed {
                provider_id: "d-1".into(),
                name: "build-mac-mini".into(),
                details: serde_json::Map::new(),
            }]),
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
    }
    let id_of = |provider_id: &'static str| {
        let pool = pool.clone();
        let workspace = workspace.clone();
        async move {
            sqlx::query_scalar::<_, i64>(
                "SELECT id FROM assets WHERE workspace_id = $1 AND provider_id = $2",
            )
            .bind(&workspace)
            .bind(provider_id)
            .fetch_one(&pool)
            .await
            .unwrap()
        }
    };
    let jane = id_of("u-jane").await;
    let omar = id_of("u-omar").await;
    let jane_record = format!("account_asset:{jane}");
    let omar_record = format!("account_asset:{omar}");
    assert_eq!(
        inventory_rows_naming(&pool, &workspace, "jane").await,
        (1, 1)
    );
    assert_eq!(
        inventory_rows_naming(&pool, &workspace, "Omar Ali").await.1,
        2
    );

    // Both accounts are classified by hand, and Activity names them for as long as they exist.
    for id in [jane, omar] {
        let path = format!("/api/assets/{id}");
        let (_, read) = send_json(&app, Method::GET, &path, &operator, None).await;
        let (status, updated) = send_json(
            &app,
            Method::PUT,
            &path,
            &operator,
            Some(json!({
                "classification": ["confidential"],
                "expectedChangedAt": read["asset"]["changedAt"],
            })),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{updated}");
    }
    let named_in_activity = async |name: &str| {
        let path = format!("/api/workspace/activity?q={name}");
        let (status, found) = send_json(&app, Method::GET, &path, &operator, None).await;
        assert_eq!(status, StatusCode::OK, "{found}");
        let stored: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM access_events event
             WHERE workspace_id = $1 AND strpos(to_jsonb(event)::text, $2) > 0",
        )
        .bind(&workspace)
        .bind(name)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(stored, 0, "Activity keeps no copy of the name");
        found["events"].as_array().unwrap().len()
    };
    assert_eq!(named_in_activity("jane@northwind.example").await, 1);
    assert_eq!(named_in_activity("omar@northwind.example").await, 1);

    // A 30-day people_records rule dates both accounts from when a sync last listed them, and
    // nothing else in the inventory.
    let (status, rule) = send_json(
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
    assert_eq!(status, StatusCode::OK, "{rule}");
    assert_eq!(rule["updatedRecordCount"], 2, "{rule}");
    assert_eq!(rule["rule"]["recordCount"], 2, "{rule}");
    let device_due: Option<DateTime<Utc>> = sqlx::query_scalar(
        "SELECT retention_due_at FROM assets WHERE workspace_id = $1 AND kind = 'device'",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(device_due, None);

    // Only Jane's account is due, and a retention run deletes it with its history.
    let (status, preview) = send_json(
        &app,
        Method::GET,
        "/api/retention/preview?evidenceClass=people_records",
        &operator,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{preview}");
    let eligible: BTreeSet<&str> = preview["eligible"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|item| item["recordId"].as_str())
        .collect();
    assert_eq!(
        eligible,
        BTreeSet::from([jane_record.as_str()]),
        "{preview}"
    );
    let (status, run) = send_json(
        &app,
        Method::POST,
        "/api/retention/run",
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "asset-retention-run-1",
            "evidenceClass": "people_records",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{run}");
    assert_eq!(run["deletedCount"], 1, "{run}");
    assert_eq!(run["tombstones"][0]["recordId"], jane_record, "{run}");
    let (status, accounts) = send_json(
        &app,
        Method::GET,
        "/api/assets?kind=account",
        &operator,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{accounts}");
    let names: Vec<&str> = accounts["assets"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|asset| asset["name"].as_str())
        .collect();
    assert_eq!(names, vec!["omar@northwind.example"], "{accounts}");
    let (status, _) = send_json(
        &app,
        Method::GET,
        &format!("/api/assets/{jane}"),
        &operator,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(
        inventory_rows_naming(&pool, &workspace, "jane").await,
        (0, 0)
    );
    assert_eq!(named_in_activity("jane@northwind.example").await, 0);

    // A data subject erasure deletes Omar's account and both of his names from its history.
    let (status, dsr) = send_json(
        &app,
        Method::POST,
        "/api/data-subject-requests",
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "asset-dsr-1",
            "receivedOn": "2026-03-10",
            "intakeChannel": "email",
            "processingRole": "controller",
            "requesterType": "employee",
            "requestTypes": ["erasure"],
            "summary": "Erase an inventory account",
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
            "requestId": "asset-dsr-exec-1",
            "targets": [{ "evidenceClass": "people_records", "recordId": omar_record }],
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{erased}");
    assert_eq!(erased["tombstones"][0]["recordId"], omar_record, "{erased}");
    assert_eq!(
        erased["tombstones"][0]["deletionTrigger"], "dsr_erasure",
        "{erased}"
    );
    let (status, after) = send_json(&app, Method::GET, "/api/assets", &operator, None).await;
    assert_eq!(status, StatusCode::OK, "{after}");
    let kinds: Vec<&str> = after["assets"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|asset| asset["kind"].as_str())
        .collect();
    assert_eq!(kinds, vec!["device"], "{after}");
    assert_eq!(after["counts"]["accounts"], 0, "{after}");
    let (status, _) = send_json(
        &app,
        Method::GET,
        &format!("/api/assets/{omar}"),
        &operator,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(
        inventory_rows_naming(&pool, &workspace, "omar").await,
        (0, 0)
    );
    assert_eq!(named_in_activity("omar@northwind.example").await, 0);

    // A later sync that still lists Omar records him as a new account, dated under the rule.
    sync_inventory_accounts(
        &pool,
        &workspace,
        Utc::now(),
        &[("u-omar", "omar@northwind.example", "Omar Ali-Khan")],
    )
    .await;
    let due: Option<DateTime<Utc>> = sqlx::query_scalar(
        "SELECT retention_due_at FROM assets WHERE workspace_id = $1 AND provider_id = 'u-omar'",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(due.is_some_and(|due| due > Utc::now()));
}
