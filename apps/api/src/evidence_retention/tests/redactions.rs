use super::*;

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
async fn check_redaction_download_returns_masked_json_headers_and_enforces_access_and_tombstones() {
    let _job_guard = JOB_RUN_ONCE_GUARD.read().await;
    let pool = test_pool().await;
    let (_dir, _store, app) = build_signed_app(pool.clone());
    let workspace = access::random_token().unwrap();
    let other_workspace = access::random_token().unwrap();
    let operator = sign_in_as(&pool, &app, &workspace, "operator", Role::Operator, &[]).await;
    let reviewer = sign_in_as(&pool, &app, &workspace, "reviewer", Role::Reviewer, &[]).await;
    let foreign = sign_in_as(
        &pool,
        &app,
        &other_workspace,
        "foreign",
        Role::Operator,
        &[],
    )
    .await;

    sqlx::query(
        "INSERT INTO checks (workspace_id, id, title, description, repository, checked_at, status, rule)
         VALUES ($1, 'chk-dl-red', 'SPF record published', 'No SPF record is published at sub.example.com.',
                 'sub.example.com', '2026-01-10T00:00:00Z'::timestamptz, 'failed', 'email-domain-spf-record-published')",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO observations (workspace_id, id, check_id, label, detail, recorded_at, source)
         VALUES ($1, 'obs-dl-1', 'chk-dl-red', 'SPF record', 'secret.internal@example.com', '2026-01-10T00:00:00Z', 'DNS TXT')",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();

    let digest = fetch_check_revision_digest(&app, &operator, "chk-dl-red").await;
    let (status, created) = send_json(
        &app,
        Method::POST,
        &format!("/api/checks/chk-dl-red/revisions/{digest}/redactions"),
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "chk-dl-red-1",
            "redactedFields": ["observations.detail", "repository"],
            "reason": "Mask internal detail before external review",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let red_id = created["redaction"]["id"].as_str().unwrap();
    let red_digest = created["redaction"]["redactedDigest"].as_str().unwrap();
    let dl_path = format!("/api/checks/chk-dl-red/revisions/{digest}/redactions/{red_id}/download");

    // Operator downloads masked JSON with explicit redaction headers.
    let (status, headers, bytes) =
        raw_request(&app, Method::GET, &dl_path, &operator, None, Vec::new()).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        headers
            .get("x-content-redacted")
            .and_then(|v| v.to_str().ok()),
        Some("true")
    );
    assert_eq!(
        headers
            .get("x-original-digest")
            .and_then(|v| v.to_str().ok()),
        Some(digest.as_str())
    );
    assert_eq!(
        headers
            .get("x-redacted-digest")
            .and_then(|v| v.to_str().ok()),
        Some(red_digest)
    );
    let body: Value = serde_json::from_slice(&bytes).expect("valid JSON redacted receipt");
    assert_eq!(body["repository"], "[REDACTED]");
    assert_eq!(body["observations"][0]["detail"], "[REDACTED]");
    assert_eq!(body["status"], "failed");
    assert!(
        !body.to_string().contains("secret.internal@example.com"),
        "masked value must not leak in download: {body}"
    );

    // Reviewer gets 403 role_not_allowed; another workspace gets 404 not_found.
    let (status, _, _) =
        raw_request(&app, Method::GET, &dl_path, &reviewer, None, Vec::new()).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, _, _) =
        raw_request(&app, Method::GET, &dl_path, &foreign, None, Vec::new()).await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    // Tombstoned redacted copy returns 409 evidence_tombstoned.
    sqlx::query(
        "UPDATE evidence_redactions SET tombstoned_at = statement_timestamp()
         WHERE workspace_id = $1 AND id = $2",
    )
    .bind(&workspace)
    .bind(red_id.parse::<i64>().unwrap())
    .execute(&pool)
    .await
    .unwrap();
    let (status, _, err_bytes) =
        raw_request(&app, Method::GET, &dl_path, &operator, None, Vec::new()).await;
    assert_eq!(status, StatusCode::CONFLICT);
    let err: Value = serde_json::from_slice(&err_bytes).unwrap();
    assert_eq!(err["error"], "evidence_tombstoned");
}
