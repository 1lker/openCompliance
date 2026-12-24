use super::*;

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn ac1_rules_start_unset_populate_existing_and_new_records_preview_and_preserve_check_digest()
{
    let _job_guard = job_run_once_turn(false).await;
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
async fn activity_hygiene_all_9_kinds_no_leaks_and_cross_workspace_404s() {
    let _job_guard = job_run_once_turn(false).await;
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

    // A rule changed without a reason records none: Activity never shows a reason nobody wrote.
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
        Some(json!({ "workspaceId": ws_a, "memberId": "op-a", "reason": "Removed from scope" })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // Verify all 9 lifecycle event kinds are present in GET /api/workspace/activity with
    // lifecycleEvent populated, the written reason on each of them, and ZERO deleted content leaked!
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
            let reason = &ev["lifecycleEvent"]["reason"];
            if ev["lifecycleEvent"]["evidenceClass"] == "uploaded_documents"
                && expected_kind == "retention_rule_updated"
            {
                assert!(reason.is_null(), "{ev}");
            } else {
                assert!(
                    reason.as_str().is_some_and(|r| !r.trim().is_empty()),
                    "every {expected_kind} lifecycleEvent must carry its reason: {ev}"
                );
            }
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
        let _job_guard = job_run_once_turn(true).await;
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

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn challenger_p1_3_tombstoned_custom_rule_hidden_and_doc_rejected_on_publish_and_pin() {
    let _job_guard = job_run_once_turn(false).await;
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
            "confirmNonPublicDisclosure": true,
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
            "confirmNonPublicDisclosure": true,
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
async fn scheduled_noop_run_preserves_last_run_and_delete_tombstoned_doc_returns_409_tombstoned() {
    let _job_guard = job_run_once_turn(false).await;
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
    // so repeated passes do not flood evidence_retention_runs or overwrite overview.lastRun while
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
async fn w2_356_11_18_25_37_38_limits_body_size_pagination_csv_nested_id_and_download_audit() {
    let _job_guard = job_run_once_turn(false).await;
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
        .and_then(|e| e.get(super::super::EVIDENCE_RETENTION_LIMITS_EXTENSION))
        .expect("x-evidence-retention-limits must be published in OpenAPI");
    assert_eq!(ext["minRetentionDays"], 1);
    assert_eq!(ext["pollIntervalSeconds"], 600);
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
async fn b75c_356_48_activity_filter_accepts_retention_scheduler_actor() {
    let _job_guard = job_run_once_turn(false).await;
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
async fn compliance_manager_cannot_configure_or_run_retention_for_unreadable_classes() {
    let _job_guard = job_run_once_turn(false).await;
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

    // Seed expired records across all 4 classes.
    insert_check_with_observation(
        &pool,
        &workspace,
        "chk-cm-scope",
        "2025-01-01T00:00:00Z",
        "Expired check receipt",
    )
    .await;
    let doc_bytes = format!("%PDF-1.7 cm scope doc {workspace}").into_bytes();
    let doc_id = upload_document(
        &app,
        &workspace,
        "privacy-mgr",
        &privacy_mgr,
        "cm-scope-doc",
        "CmScopeDoc",
        "cm-scope.pdf",
        "application/pdf",
        &doc_bytes,
    )
    .await;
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

    sqlx::query(
        "INSERT INTO workspace_member_profiles
             (workspace_id, member_id, display_name, contact_email, deactivated_at, retention_due_at)
         VALUES ($1, 'former-cm-scope', 'Former Staff', 'former.cm@example.test', '2025-01-01T00:00:00Z', '2025-01-02T00:00:00Z')",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();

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
    sqlx::query(
        "UPDATE access_events
         SET retention_due_at = '2025-01-02T00:00:00Z'
         WHERE workspace_id = $1 AND id = $2",
    )
    .bind(&workspace)
    .bind(activity_id)
    .execute(&pool)
    .await
    .unwrap();

    // 1. ComplianceManager cannot update rules for activity_log or people_records (403).
    for class in ["activity_log", "people_records"] {
        let (st, err) = send_json(
            &app,
            Method::PUT,
            &format!("/api/retention/rules/{class}"),
            &privacy_mgr,
            Some(json!({
                "workspaceId": workspace,
                "memberId": "privacy-mgr",
                "retentionDays": 1,
            })),
        )
        .await;
        assert_eq!(st, StatusCode::FORBIDDEN, "{class}: {err}");
        assert_eq!(err["error"], "role_not_allowed", "{class}: {err}");
    }

    // 2. ComplianceManager CAN update rules for uploaded_documents and connector_receipts.
    for class in ["uploaded_documents", "connector_receipts"] {
        let (st, ok) = send_json(
            &app,
            Method::PUT,
            &format!("/api/retention/rules/{class}"),
            &privacy_mgr,
            Some(json!({
                "workspaceId": workspace,
                "memberId": "privacy-mgr",
                "retentionDays": 1,
            })),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{class}: {ok}");
    }

    // Re-backdate uploaded_documents & connector_receipts so both are immediately due.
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
    sqlx::query(
        "UPDATE checks
         SET retention_due_at = '2025-01-02T00:00:00Z'
         WHERE workspace_id = $1 AND id = 'chk-cm-scope'",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();

    // 3. ComplianceManager cannot run manual retention on activity_log, people_records, or all classes (None).
    for (req_id, payload) in [
        (
            "run-cm-activity",
            json!({
                "workspaceId": workspace,
                "memberId": "privacy-mgr",
                "requestId": "run-cm-activity",
                "evidenceClass": "activity_log",
            }),
        ),
        (
            "run-cm-people",
            json!({
                "workspaceId": workspace,
                "memberId": "privacy-mgr",
                "requestId": "run-cm-people",
                "evidenceClass": "people_records",
            }),
        ),
        (
            "run-cm-all",
            json!({
                "workspaceId": workspace,
                "memberId": "privacy-mgr",
                "requestId": "run-cm-all",
            }),
        ),
    ] {
        let (st, err) = send_json(
            &app,
            Method::POST,
            "/api/retention/run",
            &privacy_mgr,
            Some(payload),
        )
        .await;
        assert_eq!(st, StatusCode::FORBIDDEN, "{req_id}: {err}");
        assert_eq!(err["error"], "role_not_allowed", "{req_id}: {err}");
    }
    assert!(store.read(&sha256_hex_bytes(&doc_bytes)).await.is_ok());

    // 4. ComplianceManager CAN run manual retention on uploaded_documents & connector_receipts.
    for (req_id, class) in [
        ("run-cm-doc", "uploaded_documents"),
        ("run-cm-chk", "connector_receipts"),
    ] {
        let (st, ok) = send_json(
            &app,
            Method::POST,
            "/api/retention/run",
            &privacy_mgr,
            Some(json!({
                "workspaceId": workspace,
                "memberId": "privacy-mgr",
                "requestId": req_id,
                "evidenceClass": class,
            })),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{class}: {ok}");
        assert_eq!(ok["deletedCount"], 1, "{class}: {ok}");
    }
    assert!(store.read(&sha256_hex_bytes(&doc_bytes)).await.is_err());

    // Expired activity_log and people_records rows remain untouched.
    let act_exists: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM access_events WHERE workspace_id = $1 AND id = $2)",
    )
    .bind(&workspace)
    .bind(activity_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(act_exists);
    let member_tombstoned: Option<DateTime<Utc>> = sqlx::query_scalar(
        "SELECT tombstoned_at FROM workspace_member_profiles
         WHERE workspace_id = $1 AND member_id = 'former-cm-scope'",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(member_tombstoned.is_none());

    // 5. Full operator (Administrator + ComplianceManager) CAN configure and run all classes.
    for class in ["activity_log", "people_records"] {
        let (st, ok) = send_json(
            &app,
            Method::PUT,
            &format!("/api/retention/rules/{class}"),
            &full_op,
            Some(json!({
                "workspaceId": workspace,
                "memberId": "full-op",
                "retentionDays": 1,
            })),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{class}: {ok}");
    }
    sqlx::query(
        "UPDATE access_events
         SET retention_due_at = '2025-01-02T00:00:00Z'
         WHERE workspace_id = $1 AND id = $2",
    )
    .bind(&workspace)
    .bind(activity_id)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "UPDATE workspace_member_profiles
         SET deactivated_at = '2025-01-01T00:00:00Z', retention_due_at = '2025-01-02T00:00:00Z'
         WHERE workspace_id = $1 AND member_id = 'former-cm-scope'",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();

    let (st, full_run) = send_json(
        &app,
        Method::POST,
        "/api/retention/run",
        &full_op,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "full-op",
            "requestId": "run-full-all",
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{full_run}");
    assert!(
        full_run["deletedCount"].as_i64().unwrap() >= 2,
        "{full_run}"
    );
}
