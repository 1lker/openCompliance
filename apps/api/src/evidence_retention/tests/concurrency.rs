use super::*;

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn retention_vs_concurrent_legal_hold_and_pin_never_destroys_held_record() {
    let _job_guard = JOB_RUN_ONCE_GUARD.read().await;
    let pool = test_pool().await;
    let (_dir, store, app) = build_signed_app(pool.clone());
    let workspace = access::random_token().unwrap();
    let operator = sign_in_as(&pool, &app, &workspace, "operator", Role::Operator, &[]).await;

    // Configure 1-day retention on uploaded_documents.
    let (status, resp) = send_json(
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
    assert_eq!(status, StatusCode::OK, "{resp}");

    // --- Sub-case A: Class-wide legal hold vs concurrent retention run via L2 advisory lock ---
    let doc_a_bytes = format!("%PDF-1.7 subcase-a {workspace}").into_bytes();
    let doc_a_digest = sha256_hex_bytes(&doc_a_bytes);
    let doc_a = upload_document(
        &app,
        &workspace,
        "operator",
        &operator,
        "w1-356-1-doc-a",
        "HeldDocA",
        "held-a.pdf",
        "application/pdf",
        &doc_a_bytes,
    )
    .await;
    sqlx::query(
        "UPDATE evidence_document_versions
         SET uploaded_at = '2025-01-01T00:00:00Z', retention_due_at = '2025-01-02T00:00:00Z'
         WHERE workspace_id = $1 AND document_id = $2",
    )
    .bind(&workspace)
    .bind(doc_a.parse::<i64>().unwrap())
    .execute(&pool)
    .await
    .unwrap();

    // Tx A holds L2 shared (same lock place_hold acquires) before inserting a class-wide hold.
    let mut tx_a = pool.begin().await.unwrap();
    let holder_pid_a: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *tx_a)
        .await
        .unwrap();
    sqlx::query("SELECT pg_advisory_xact_lock_shared(hashtextextended($1, 0))")
        .bind(format!(
            "evidence-retention-lifecycle:{workspace}:uploaded_documents"
        ))
        .execute(&mut *tx_a)
        .await
        .unwrap();

    let run_pool = pool.clone();
    let run_store = store.clone();
    let run_ws = workspace.clone();
    let run_task = tokio::spawn(async move {
        execute_retention_run(
            &run_pool,
            Some(&run_store),
            ExecuteRunParams {
                workspace_id: &run_ws,
                actor_member_id: "operator",
                trigger: DeletionTrigger::Manual,
                evidence_class: Some(EvidenceRetentionClass::UploadedDocuments),
                reason: Some("Concurrent hold race"),
                request_id: Some("w1-356-1-run-a"),
                request_digest: Some(&[1u8; 32]),
            },
        )
        .await
    });

    assert!(
        wait_for_pg_blocker(&pool, holder_pid_a, &run_task).await,
        "execute_retention_run must block on L2 exclusive while legal hold holds L2 shared"
    );

    let hold_a_id: i64 = sqlx::query_scalar(
        "INSERT INTO evidence_legal_holds
             (workspace_id, evidence_class, record_id, title, reason, placed_by_member_id, request_id)
         VALUES ($1, 'uploaded_documents', NULL, 'Concurrent Class Hold',
                 'Litigation freeze before deletion', 'operator', 'w1-356-1-hold-a')
         RETURNING id",
    )
    .bind(&workspace)
    .fetch_one(&mut *tx_a)
    .await
    .unwrap();
    tx_a.commit().await.unwrap();

    let outcome_a = run_task.await.unwrap().unwrap();
    assert_eq!(outcome_a.deleted_count, 0);
    assert_eq!(outcome_a.held_count, 1);
    assert!(
        store.read(&doc_a_digest).await.is_ok(),
        "held document blob must remain intact on disk"
    );

    // Symmetric direction: prove place_hold itself acquires L2 shared and waits while L2 exclusive
    // is held by an in-flight retention run.
    let mut tx_l2x = pool.begin().await.unwrap();
    let holder_pid_l2x: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *tx_l2x)
        .await
        .unwrap();
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1, 0))")
        .bind(format!(
            "evidence-retention-lifecycle:{workspace}:uploaded_documents"
        ))
        .execute(&mut *tx_l2x)
        .await
        .unwrap();

    let hold_app = app.clone();
    let hold_cookie = operator.clone();
    let hold_ws = workspace.clone();
    let place_hold_task = tokio::spawn(async move {
        send_json(
            &hold_app,
            Method::POST,
            "/api/retention/legal-holds",
            &hold_cookie,
            Some(json!({
                "workspaceId": hold_ws,
                "memberId": "operator",
                "requestId": "w1-356-1-hold-sym",
                "evidenceClass": "uploaded_documents",
                "title": "Symmetric L2 Hold",
                "reason": "Must serialize with retention L2 exclusive",
            })),
        )
        .await
    });

    assert!(
        wait_for_pg_blocker(&pool, holder_pid_l2x, &place_hold_task).await,
        "place_hold must acquire L2 shared and wait behind retention L2 exclusive"
    );
    tx_l2x.rollback().await.unwrap();
    let (status, hold_sym_resp) = place_hold_task.await.unwrap();
    assert_eq!(status, StatusCode::CREATED, "{hold_sym_resp}");

    // Release both class-wide holds so Sub-case B tests pin vs FOR UPDATE cleanly.
    for hid in [
        hold_a_id.to_string(),
        hold_sym_resp["hold"]["id"].as_str().unwrap().to_owned(),
    ] {
        let (status, rel) = send_json(
            &app,
            Method::POST,
            &format!("/api/retention/legal-holds/{hid}/release"),
            &operator,
            Some(json!({
                "workspaceId": workspace,
                "memberId": "operator",
                "requestId": format!("w1-356-1-rel-{hid}"),
                "reason": "Clear before pin sub-case",
            })),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{rel}");
    }

    // --- Sub-case B: Concurrent control pin vs retention run (FOR SHARE vs FOR UPDATE re-check) ---
    let ctrl_b = create_control(
        &app,
        &workspace,
        "operator",
        &operator,
        "w1-356-1-ctrl-b",
        "CC6.1 Concurrent Pin Control",
    )
    .await;
    let doc_b_bytes = format!("%PDF-1.7 subcase-b {workspace}").into_bytes();
    let doc_b_digest = sha256_hex_bytes(&doc_b_bytes);
    let doc_b = upload_document(
        &app,
        &workspace,
        "operator",
        &operator,
        "w1-356-1-doc-b",
        "PinnedDocB",
        "pinned-b.pdf",
        "application/pdf",
        &doc_b_bytes,
    )
    .await;
    let doc_b_id = doc_b.parse::<i64>().unwrap();
    // Mark doc_a non-due so Sub-case B isolates doc_b cleanly.
    sqlx::query(
        "UPDATE evidence_document_versions SET retention_due_at = NULL
         WHERE workspace_id = $1 AND document_id = $2",
    )
    .bind(&workspace)
    .bind(doc_a.parse::<i64>().unwrap())
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "UPDATE evidence_document_versions
         SET uploaded_at = '2025-01-01T00:00:00Z', retention_due_at = '2025-01-02T00:00:00Z'
         WHERE workspace_id = $1 AND document_id = $2",
    )
    .bind(&workspace)
    .bind(doc_b_id)
    .execute(&pool)
    .await
    .unwrap();

    // Tx B holds FOR SHARE on evidence_document_versions (matching document_pins::pin) while
    // inserting a new pin that has NOT committed yet when retention begins.
    let mut tx_b = pool.begin().await.unwrap();
    let holder_pid_b: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *tx_b)
        .await
        .unwrap();
    let content_digest_b: String = sqlx::query_scalar(
        "SELECT content_digest FROM evidence_document_versions
         WHERE workspace_id = $1 AND document_id = $2 AND version = 1
         FOR SHARE",
    )
    .bind(&workspace)
    .bind(doc_b_id)
    .fetch_one(&mut *tx_b)
    .await
    .unwrap();

    let run_pool_b = pool.clone();
    let run_store_b = store.clone();
    let run_ws_b = workspace.clone();
    let run_task_b = tokio::spawn(async move {
        execute_retention_run(
            &run_pool_b,
            Some(&run_store_b),
            ExecuteRunParams {
                workspace_id: &run_ws_b,
                actor_member_id: "operator",
                trigger: DeletionTrigger::Manual,
                evidence_class: Some(EvidenceRetentionClass::UploadedDocuments),
                reason: Some("Concurrent pin race"),
                request_id: Some("w1-356-1-run-b"),
                request_digest: Some(&[2u8; 32]),
            },
        )
        .await
    });

    assert!(
        wait_for_pg_blocker(&pool, holder_pid_b, &run_task_b).await,
        "delete_record_to_tombstone must block on FOR UPDATE while pin holds FOR SHARE"
    );

    sqlx::query(
        "INSERT INTO control_document_pins
             (workspace_id, control_id, control_revision, document_id, document_version,
              content_digest, evidence_on, pinned_by_member_id, request_id)
         VALUES ($1, $2, 1, $3, 1, $4, '2026-01-12', 'operator', 'w1-356-1-pin-b')",
    )
    .bind(&workspace)
    .bind(ctrl_b.parse::<i64>().unwrap())
    .bind(doc_b_id)
    .bind(&content_digest_b)
    .execute(&mut *tx_b)
    .await
    .unwrap();
    tx_b.commit().await.unwrap();

    let outcome_b = run_task_b.await.unwrap().unwrap();
    assert_eq!(
        outcome_b.deleted_count, 0,
        "post-FOR UPDATE blocker re-check must detect concurrent pin and never delete"
    );
    assert_eq!(outcome_b.held_count, 1);

    let tombstoned: Option<DateTime<Utc>> = sqlx::query_scalar(
        "SELECT tombstoned_at FROM evidence_document_versions
         WHERE workspace_id = $1 AND document_id = $2 AND version = 1",
    )
    .bind(&workspace)
    .bind(doc_b_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(tombstoned.is_none());
    assert!(
        store.read(&doc_b_digest).await.is_ok(),
        "concurrently pinned document blob must stay intact"
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn retention_run_vs_concurrent_rule_clear_never_deletes_unexpired_record() {
    let _job_guard = JOB_RUN_ONCE_GUARD.read().await;
    let pool = test_pool().await;
    let (_dir, store, app) = build_signed_app(pool.clone());
    let workspace = access::random_token().unwrap();
    let operator = sign_in_as(&pool, &app, &workspace, "operator", Role::Operator, &[]).await;

    let (status, resp) = send_json(
        &app,
        Method::PUT,
        "/api/retention/rules/uploaded_documents",
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "retentionDays": 30,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{resp}");

    let doc_bytes = format!("%PDF-1.7 rule-clear {workspace}").into_bytes();
    let doc_digest = sha256_hex_bytes(&doc_bytes);
    let doc_id = upload_document(
        &app,
        &workspace,
        "operator",
        &operator,
        "w1-356-2-doc",
        "RuleClearDoc",
        "rule-clear.pdf",
        "application/pdf",
        &doc_bytes,
    )
    .await;
    let doc_id_num = doc_id.parse::<i64>().unwrap();
    sqlx::query(
        "UPDATE evidence_document_versions
         SET uploaded_at = '2025-01-01T00:00:00Z', retention_due_at = '2025-01-02T00:00:00Z'
         WHERE workspace_id = $1 AND document_id = $2",
    )
    .bind(&workspace)
    .bind(doc_id_num)
    .execute(&pool)
    .await
    .unwrap();

    // Part 1: Tx A acquires L3 exclusive (simulating update_rule clearing retention_days = NULL).
    let mut tx_a = pool.begin().await.unwrap();
    let holder_pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *tx_a)
        .await
        .unwrap();
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1, 0))")
        .bind(format!(
            "evidence-retention-rule:{workspace}:uploaded_documents"
        ))
        .execute(&mut *tx_a)
        .await
        .unwrap();

    let run_pool = pool.clone();
    let run_store = store.clone();
    let run_ws = workspace.clone();
    let run_task = tokio::spawn(async move {
        execute_retention_run(
            &run_pool,
            Some(&run_store),
            ExecuteRunParams {
                workspace_id: &run_ws,
                actor_member_id: "operator",
                trigger: DeletionTrigger::Manual,
                evidence_class: Some(EvidenceRetentionClass::UploadedDocuments),
                reason: Some("Rule clear concurrency test"),
                request_id: Some("w1-356-2-run"),
                request_digest: Some(&[3u8; 32]),
            },
        )
        .await
    });

    assert!(
        wait_for_pg_blocker(&pool, holder_pid, &run_task).await,
        "execute_retention_run must wait on L3 shared while update_rule holds L3 exclusive"
    );

    sqlx::query(
        "UPDATE evidence_retention_rules
         SET retention_days = NULL
         WHERE workspace_id = $1 AND evidence_class = 'uploaded_documents'",
    )
    .bind(&workspace)
    .execute(&mut *tx_a)
    .await
    .unwrap();
    sqlx::query(
        "UPDATE evidence_document_versions
         SET retention_due_at = NULL
         WHERE workspace_id = $1 AND document_id = $2",
    )
    .bind(&workspace)
    .bind(doc_id_num)
    .execute(&mut *tx_a)
    .await
    .unwrap();
    tx_a.commit().await.unwrap();

    let outcome = run_task.await.unwrap().unwrap();
    assert_eq!(outcome.deleted_count, 0);
    assert_eq!(outcome.held_count, 0);
    assert!(store.read(&doc_digest).await.is_ok());

    // Part 2: Direct verify_due re-check under FOR UPDATE returns NoLongerDue both when
    // retention_due_at is NULL and when retention_due_at was extended into the future.
    {
        let mut tx = pool.begin().await.unwrap();
        let res = delete_record_to_tombstone(
            &mut tx,
            DeleteRecordParams {
                workspace_id: &workspace,
                evidence_class: EvidenceRetentionClass::UploadedDocuments,
                record_id: &format!("{doc_id}:v1"),
                actor_member_id: "operator",
                trigger: DeletionTrigger::Manual,
                reason: "Verify NULL due date skipped",
                dsr_request_id: None,
                verify_due: true,
                check_blockers: true,
            },
        )
        .await
        .unwrap();
        assert!(matches!(res, DeleteRecordOutcome::NoLongerDue), "{res:?}");
        tx.commit().await.unwrap();
    }

    sqlx::query(
        "UPDATE evidence_document_versions
         SET retention_due_at = statement_timestamp() + interval '10 days'
         WHERE workspace_id = $1 AND document_id = $2",
    )
    .bind(&workspace)
    .bind(doc_id_num)
    .execute(&pool)
    .await
    .unwrap();
    {
        let mut tx = pool.begin().await.unwrap();
        let res = delete_record_to_tombstone(
            &mut tx,
            DeleteRecordParams {
                workspace_id: &workspace,
                evidence_class: EvidenceRetentionClass::UploadedDocuments,
                record_id: &format!("{doc_id}:v1"),
                actor_member_id: "operator",
                trigger: DeletionTrigger::Manual,
                reason: "Verify future due date skipped",
                dsr_request_id: None,
                verify_due: true,
                check_blockers: true,
            },
        )
        .await
        .unwrap();
        assert!(matches!(res, DeleteRecordOutcome::NoLongerDue), "{res:?}");
        tx.commit().await.unwrap();
    }
    assert!(store.read(&doc_digest).await.is_ok());
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn cleanup_unreferenced_blobs_waits_for_uncommitted_github_store_write() {
    use std::num::NonZeroU64;

    let _job_guard = JOB_RUN_ONCE_GUARD.read().await;
    let pool = test_pool().await;
    let dir = TempDir::new().unwrap();
    let store = EvidenceStore::create(dir.path().join("evidence")).unwrap();
    let ws_a = access::random_token().unwrap();
    let ws_b = access::random_token().unwrap();
    sqlx::query("INSERT INTO workspaces (id) VALUES ($1), ($2)")
        .bind(&ws_a)
        .bind(&ws_b)
        .execute(&pool)
        .await
        .unwrap();

    let repo = crate::github_transport::Repository {
        owner: "acme",
        name: "shared-pr-blob",
    };
    let pr_number = NonZeroU64::new(404).unwrap();

    // Workspace A captures the deterministic PR and commits.
    let check_a_id = {
        let mut tx = pool.begin().await.unwrap();
        let stored = crate::github_store::store_capture(
            &mut tx,
            Some(&store),
            &ws_a,
            &repo,
            pr_number,
            deterministic_github_capture(),
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
        stored.check_id
    };
    let digest: String = sqlx::query_scalar(
        "SELECT artifact_digest FROM github_change_captures
         WHERE workspace_id = $1 AND check_id = $2",
    )
    .bind(&ws_a)
    .bind(&check_a_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(store.read(&digest).await.is_ok());

    // Workspace A tombstones its check, capturing candidate_digests = [digest] (before cleanup).
    let candidate_digests = {
        let mut tx = pool.begin().await.unwrap();
        let outcome = match delete_record_to_tombstone(
            &mut tx,
            DeleteRecordParams {
                workspace_id: &ws_a,
                evidence_class: EvidenceRetentionClass::ConnectorReceipts,
                record_id: &check_a_id,
                actor_member_id: "operator",
                trigger: DeletionTrigger::Manual,
                reason: "Tombstone workspace A capture",
                dsr_request_id: None,
                verify_due: false,
                check_blockers: false,
            },
        )
        .await
        .unwrap()
        {
            DeleteRecordOutcome::Deleted(outcome) => outcome,
            other => panic!("expected Deleted, got {other:?}"),
        };
        tx.commit().await.unwrap();
        outcome.candidate_digests
    };
    assert!(
        candidate_digests.contains(&digest),
        "expected tombstoned GitHub capture digest in candidates: {candidate_digests:?}"
    );

    // Workspace B writes the identical PR payload in an open, uncommitted transaction.
    let mut tx_b = pool.begin().await.unwrap();
    let holder_pid_b: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *tx_b)
        .await
        .unwrap();
    let stored_b = crate::github_store::store_capture(
        &mut tx_b,
        Some(&store),
        &ws_b,
        &repo,
        pr_number,
        deterministic_github_capture(),
    )
    .await
    .unwrap();
    let digest_b: String = sqlx::query_scalar(
        "SELECT artifact_digest FROM github_change_captures
         WHERE workspace_id = $1 AND check_id = $2",
    )
    .bind(&ws_b)
    .bind(&stored_b.check_id)
    .fetch_one(&mut *tx_b)
    .await
    .unwrap();
    assert_eq!(digest_b, digest);

    // Spawn cleanup_unreferenced_blobs while tx_b is still uncommitted.
    let cleanup_pool = pool.clone();
    let cleanup_store = store.clone();
    let cleanup_digests = candidate_digests.clone();
    let cleanup_task = tokio::spawn(async move {
        cleanup_unreferenced_blobs(&cleanup_pool, Some(&cleanup_store), &cleanup_digests).await;
    });

    assert!(
        wait_for_pg_blocker(&pool, holder_pid_b, &cleanup_task).await,
        "cleanup_unreferenced_blobs must block on L5 exclusive until github_store's L5 shared lock commits"
    );

    // Commit Workspace B's capture, then wait for cleanup to complete.
    tx_b.commit().await.unwrap();
    cleanup_task.await.unwrap();

    // Blob MUST survive for Workspace B's committed capture!
    assert!(
        store.read(&digest).await.is_ok(),
        "blob referenced by Workspace B's committed GitHub capture must NOT be unlinked"
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn b75c_356_44_check_redaction_locks_against_retention_and_dsr_erasure() {
    let _job_guard = JOB_RUN_ONCE_GUARD.read().await;
    let pool = test_pool().await;
    let (_dir, store, app) = build_signed_app(pool.clone());
    let workspace = access::random_token().unwrap();
    let operator = sign_in_as(&pool, &app, &workspace, "operator", Role::Operator, &[]).await;

    insert_check_with_observation(
        &pool,
        &workspace,
        "b75c-44-chk-ret",
        "2025-01-01T10:00:00Z",
        "alice@contoso.example",
    )
    .await;
    insert_check_with_observation(
        &pool,
        &workspace,
        "b75c-44-chk-dsr",
        "2025-01-01T11:00:00Z",
        "bob@contoso.example",
    )
    .await;

    // Fetch revision digests without saving a receipt on `b75c-44-chk-dsr` so we exercise BOTH the
    // existing-receipt path and the `reviews::save_receipt` path.
    let ret_digest = fetch_check_revision_digest(&app, &operator, "b75c-44-chk-ret").await;
    let dsr_digest = fetch_check_revision_digest(&app, &operator, "b75c-44-chk-dsr").await;
    // Save a receipt on `b75c-44-chk-ret` by running a review disposition or reading via check redaction?
    // Even simpler: save an explicit receipt row for `b75c-44-chk-ret` via `check_review_store::save_receipt`
    // while leaving `b75c-44-chk-dsr` with NO receipt row!
    let (st, ret_review) = send_json(
        &app,
        Method::GET,
        "/api/checks/b75c-44-chk-ret/review",
        &operator,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{ret_review}");

    // --- Scenario 1A: Retention run holds L2(X, CR) -> create_check_redaction waits via pg_locks ---
    let mut tx_ret = pool.begin().await.unwrap();
    let pid_ret: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *tx_ret)
        .await
        .unwrap();
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1, 0))")
        .bind(format!(
            "evidence-retention-lifecycle:{workspace}:connector_receipts"
        ))
        .execute(&mut *tx_ret)
        .await
        .unwrap();

    let red_app = app.clone();
    let red_cookie = operator.clone();
    let red_ws = workspace.clone();
    let red_digest = ret_digest.clone();
    let redact_task = tokio::spawn(async move {
        send_json(
            &red_app,
            Method::POST,
            &format!("/api/checks/b75c-44-chk-ret/revisions/{red_digest}/redactions"),
            &red_cookie,
            Some(json!({
                "workspaceId": red_ws,
                "memberId": "operator",
                "requestId": "b75c-44-red-ret",
                "redactedFields": ["repository", "observations.detail"],
                "reason": "Must fail with 409 when retention tombstones check",
            })),
        )
        .await
    });

    assert!(
        wait_for_pg_blocker(&pool, pid_ret, &redact_task).await,
        "create_check_redaction must acquire L2(S, CR) and wait behind retention L2(X, CR)"
    );

    // Tombstone the check inside Tx A and commit.
    let del_outcome = delete_record_to_tombstone(
        &mut tx_ret,
        DeleteRecordParams {
            workspace_id: &workspace,
            evidence_class: EvidenceRetentionClass::ConnectorReceipts,
            record_id: "b75c-44-chk-ret",
            actor_member_id: "operator",
            trigger: DeletionTrigger::Manual,
            reason: "Retention tombstoning during check redaction race",
            dsr_request_id: None,
            verify_due: false,
            check_blockers: false,
        },
    )
    .await
    .unwrap();
    assert!(matches!(del_outcome, DeleteRecordOutcome::Deleted(_)));
    tx_ret.commit().await.unwrap();

    let (st, red_resp) = redact_task.await.unwrap();
    assert_eq!(st, StatusCode::CONFLICT, "{red_resp}");
    assert_eq!(red_resp["error"], "evidence_tombstoned");

    let live_redactions: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM evidence_redactions
         WHERE workspace_id = $1 AND check_id = 'b75c-44-chk-ret' AND tombstoned_at IS NULL",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(live_redactions, 0);

    // --- Scenario 1B: Reverse direction — checks FOR SHARE held while DSR erasure runs ---
    let (st, dsr_resp) = send_json(
        &app,
        Method::POST,
        "/api/data-subject-requests",
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "b75c-44-dsr-create",
            "receivedOn": "2026-01-10",
            "intakeChannel": "email",
            "processingRole": "controller",
            "requesterType": "customer_user",
            "requestTypes": ["erasure"],
            "summary": "Art. 17 erasure check redaction race",
            "ownerMemberId": "operator",
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{dsr_resp}");
    let dsr_id = dsr_resp["request"]["id"].as_str().unwrap().to_owned();

    // Hold FOR UPDATE on `checks` for `b75c-44-chk-dsr` (matching DSR erasure's row lock without
    // holding L2, proving `create_check_redaction` ALSO locks `checks FOR SHARE`!).
    let mut tx_row = pool.begin().await.unwrap();
    let pid_row: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *tx_row)
        .await
        .unwrap();
    sqlx::query(
        "SELECT 1 FROM checks WHERE workspace_id = $1 AND id = 'b75c-44-chk-dsr' FOR UPDATE",
    )
    .bind(&workspace)
    .fetch_one(&mut *tx_row)
    .await
    .unwrap();

    let red_app2 = app.clone();
    let red_cookie2 = operator.clone();
    let red_ws2 = workspace.clone();
    let red_digest2 = dsr_digest.clone();
    let redact_dsr_task = tokio::spawn(async move {
        send_json(
            &red_app2,
            Method::POST,
            &format!("/api/checks/b75c-44-chk-dsr/revisions/{red_digest2}/redactions"),
            &red_cookie2,
            Some(json!({
                "workspaceId": red_ws2,
                "memberId": "operator",
                "requestId": "b75c-44-red-dsr",
                "redactedFields": ["repository", "observations.detail"],
                "reason": "Must block on checks FOR SHARE until DSR erasure finishes",
            })),
        )
        .await
    });

    assert!(
        wait_for_pg_blocker(&pool, pid_row, &redact_dsr_task).await,
        "create_check_redaction must lock checks FOR SHARE and wait behind FOR UPDATE"
    );

    // Tombstone via DSR erasure trigger inside tx_row and commit.
    let dsr_del = delete_record_to_tombstone(
        &mut tx_row,
        DeleteRecordParams {
            workspace_id: &workspace,
            evidence_class: EvidenceRetentionClass::ConnectorReceipts,
            record_id: "b75c-44-chk-dsr",
            actor_member_id: "operator",
            trigger: DeletionTrigger::DsrErasure,
            reason: "DSR erasure race",
            dsr_request_id: Some(dsr_id.parse::<i64>().unwrap()),
            verify_due: false,
            check_blockers: false,
        },
    )
    .await
    .unwrap();
    assert!(matches!(dsr_del, DeleteRecordOutcome::Deleted(_)));
    tx_row.commit().await.unwrap();

    let (st, red_dsr_resp) = redact_dsr_task.await.unwrap();
    assert_eq!(st, StatusCode::CONFLICT, "{red_dsr_resp}");
    assert_eq!(red_dsr_resp["error"], "evidence_tombstoned");

    // Neither live redactions NOR live unredacted review_evidence_receipts may exist for `b75c-44-chk-dsr`.
    let live_dsr_rows: (i64, i64) = sqlx::query_as(
        "SELECT
             (SELECT count(*) FROM evidence_redactions
              WHERE workspace_id = $1 AND check_id = 'b75c-44-chk-dsr' AND tombstoned_at IS NULL),
             (SELECT count(*) FROM review_evidence_receipts
              WHERE workspace_id = $1 AND check_id = 'b75c-44-chk-dsr' AND tombstoned_at IS NULL)",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(live_dsr_rows, (0, 0));

    // Also prove real POST /api/data-subject-requests/{id}/erasure/execute blocks behind L2(S, CR)
    // held by an active check redaction.
    insert_check_with_observation(
        &pool,
        &workspace,
        "b75c-44-chk-dsr2",
        "2025-01-01T12:00:00Z",
        "carol@contoso.example",
    )
    .await;
    let mut tx_l2s = pool.begin().await.unwrap();
    let pid_l2s: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *tx_l2s)
        .await
        .unwrap();
    sqlx::query("SELECT pg_advisory_xact_lock_shared(hashtextextended($1, 0))")
        .bind(format!(
            "evidence-retention-lifecycle:{workspace}:connector_receipts"
        ))
        .execute(&mut *tx_l2s)
        .await
        .unwrap();

    let dsr_app = app.clone();
    let dsr_cookie = operator.clone();
    let dsr_ws = workspace.clone();
    let dsr_id_clone = dsr_id.clone();
    let dsr_task = tokio::spawn(async move {
        send_json(
            &dsr_app,
            Method::POST,
            &format!("/api/data-subject-requests/{dsr_id_clone}/erasure/execute"),
            &dsr_cookie,
            Some(json!({
                "workspaceId": dsr_ws,
                "memberId": "operator",
                "requestId": "b75c-44-dsr-exec",
                "targets": [
                    { "evidenceClass": "connector_receipts", "recordId": "b75c-44-chk-dsr2" }
                ],
            })),
        )
        .await
    });

    assert!(
        wait_for_pg_blocker(&pool, pid_l2s, &dsr_task).await,
        "DSR erasure must wait on L2(X, CR) while check redaction holds L2(S, CR)"
    );
    tx_l2s.rollback().await.unwrap();
    let (st, dsr_exec_resp) = dsr_task.await.unwrap();
    assert_eq!(st, StatusCode::OK, "{dsr_exec_resp}");
    assert_eq!(
        dsr_exec_resp["tombstones"].as_array().unwrap().len(),
        1,
        "{dsr_exec_resp}"
    );
    let _ = store;
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn b75c_356_45a_lock_order_cycle_a_rules_engagement_and_retest_no_deadlock() {
    let _job_guard = JOB_RUN_ONCE_GUARD.read().await;
    let pool = test_pool().await;
    let (_dir, _store, app) = build_signed_app(pool.clone());
    let workspace = access::random_token().unwrap();
    let operator = sign_in_as(&pool, &app, &workspace, "operator", Role::Operator, &[]).await;

    // Insert check_z BEFORE check_a so heap-scan order is `check_z` -> `check_a` (reverse of
    // canonical `COLLATE "C" ASC` order `check_a` -> `check_z`).
    let check_z = "b75c-45a-check-z";
    let check_a = "b75c-45a-check-a";
    insert_check_with_observation(
        &pool,
        &workspace,
        check_z,
        "2026-01-10T10:00:00Z",
        "z-observation",
    )
    .await;
    insert_check_with_observation(
        &pool,
        &workspace,
        check_a,
        "2026-01-10T11:00:00Z",
        "a-observation",
    )
    .await;

    // --- Sub-case 1: rules::update_rule(CR) vs retest-order lock (`check_a` then `check_z`) ---
    let mut tx_retest_sim = pool.begin().await.unwrap();
    let pid_sim: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *tx_retest_sim)
        .await
        .unwrap();
    // Acquire `check_a` first (matching `retest::link` locking `ORDER BY id COLLATE "C" ASC`).
    sqlx::query("SELECT id FROM checks WHERE workspace_id = $1 AND id = $2 FOR UPDATE")
        .bind(&workspace)
        .bind(check_a)
        .fetch_one(&mut *tx_retest_sim)
        .await
        .unwrap();

    let rule_app = app.clone();
    let rule_cookie = operator.clone();
    let rule_ws = workspace.clone();
    let rule_task = tokio::spawn(async move {
        send_json(
            &rule_app,
            Method::PUT,
            "/api/retention/rules/connector_receipts",
            &rule_cookie,
            Some(json!({
                "workspaceId": rule_ws,
                "memberId": "operator",
                "retentionDays": 365,
            })),
        )
        .await
    });

    assert!(
        wait_for_pg_blocker(&pool, pid_sim, &rule_task).await,
        "rules::update_rule(CR) must block on check_a in COLLATE \"C\" ASC order"
    );

    // Request `check_z` FOR UPDATE while `rule_task` is blocked on `check_a`.
    // Without the ordered MATERIALIZED CTE in rules.rs, heap scan visits `check_z` first -> 40P01!
    let locked_z: String =
        sqlx::query_scalar("SELECT id FROM checks WHERE workspace_id = $1 AND id = $2 FOR UPDATE")
            .bind(&workspace)
            .bind(check_z)
            .fetch_one(&mut *tx_retest_sim)
            .await
            .expect(
                "canonical lock order must prevent 40P01 between retest and rules::update_rule",
            );
    assert_eq!(locked_z, check_z);
    tx_retest_sim.commit().await.unwrap();

    let (st, rule_resp) = rule_task.await.unwrap();
    assert_eq!(st, StatusCode::OK, "{rule_resp}");

    // --- Sub-case 2: audit_engagement::create (selection `check_z` + nonconformity `check_a`)
    //     vs retest-order lock (`check_a` then `check_z`) ---
    let digest_z = fetch_check_revision_digest(&app, &operator, check_z).await;
    let nc_id: i64 = sqlx::query_scalar(
        "INSERT INTO nonconformities
             (workspace_id, source_kind, check_id, discovered_on, created_by_member_id, request_id, request_digest)
         VALUES ($1, 'failed_check', $2, '2026-01-12', 'operator', 'b75c-45a-nc', $3)
         RETURNING id",
    )
    .bind(&workspace)
    .bind(check_a)
    .bind(vec![45u8; 32])
    .fetch_one(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO nonconformity_revisions
             (workspace_id, nonconformity_id, revision, title, description, severity,
              owner_member_id, due_on, status, revised_by_member_id, request_id, request_digest)
         VALUES ($1, $2, 1, 'NC Check A', 'Desc', 'high', 'operator', '2030-01-01', 'open',
                 'operator', 'b75c-45a-nc-rev', $3)",
    )
    .bind(&workspace)
    .bind(nc_id)
    .bind(vec![46u8; 32])
    .execute(&pool)
    .await
    .unwrap();

    let mut tx_retest_sim2 = pool.begin().await.unwrap();
    let pid_sim2: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *tx_retest_sim2)
        .await
        .unwrap();
    sqlx::query("SELECT id FROM checks WHERE workspace_id = $1 AND id = $2 FOR UPDATE")
        .bind(&workspace)
        .bind(check_a)
        .fetch_one(&mut *tx_retest_sim2)
        .await
        .unwrap();

    let today = Utc::now().date_naive();
    let access_end = (today + chrono::Duration::days(30))
        .format("%Y-%m-%d")
        .to_string();
    let access_start = today.format("%Y-%m-%d").to_string();

    let eng_app = app.clone();
    let eng_cookie = operator.clone();
    let eng_ws = workspace.clone();
    let eng_nc = nc_id.to_string();
    let eng_task = tokio::spawn(async move {
        send_json(
            &eng_app,
            Method::POST,
            "/api/audit-engagements",
            &eng_cookie,
            Some(json!({
                "workspaceId": eng_ws,
                "memberId": "operator",
                "requestId": "b75c-45a-eng",
                "title": "Ordered Lock Engagement",
                "periodFrom": "2026-01-01",
                "periodUntil": "2026-01-31",
                "accessStartsOn": access_start,
                "accessEndsOn": access_end,
                "selections": [
                    { "kind": "check", "checkId": check_z, "evidenceRevisionDigest": digest_z }
                ],
                "nonconformityIds": [eng_nc],
            })),
        )
        .await
    });

    assert!(
        wait_for_pg_blocker(&pool, pid_sim2, &eng_task).await,
        "audit_engagement::create must pre-lock check_a before check_z in one COLLATE \"C\" ASC pass"
    );

    // Without the single global pre-lock pass, `audit_engagement::create` locks `check_z` in
    // `selections` first and then blocks on `check_a` in `nonconformities` -> instant 40P01!
    let locked_z2: String = sqlx::query_scalar(
        "SELECT id FROM checks WHERE workspace_id = $1 AND id = $2 FOR UPDATE",
    )
    .bind(&workspace)
    .bind(check_z)
    .fetch_one(&mut *tx_retest_sim2)
    .await
    .expect("canonical lock order must prevent 40P01 between retest and audit_engagement::create");
    assert_eq!(locked_z2, check_z);
    tx_retest_sim2.commit().await.unwrap();

    let (st, eng_resp) = eng_task.await.unwrap();
    assert_eq!(st, StatusCode::CREATED, "{eng_resp}");
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn b75c_356_45c_platform_migration_three_way_fifo_no_deadlock() {
    const FIXTURE_ARCHIVE: &[u8] =
        include_bytes!("../../../../web/tests/fixtures/ciso-assistant-backup-full.tar.gz");

    let _job_guard = JOB_RUN_ONCE_GUARD.read().await;
    let pool = test_pool().await;
    let (_dir, _store, app) = build_signed_app(pool.clone());
    let workspace = access::random_token().unwrap();
    let operator = sign_in_as(&pool, &app, &workspace, "operator", Role::Operator, &[]).await;

    // Tx U holds L3(X, UD) — the exact rule lock held by PUT /api/retention/rules/uploaded_documents.
    let mut tx_u = pool.begin().await.unwrap();
    let pid_u: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *tx_u)
        .await
        .unwrap();
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1, 0))")
        .bind(format!(
            "evidence-retention-rule:{workspace}:uploaded_documents"
        ))
        .execute(&mut *tx_u)
        .await
        .unwrap();

    // Spawn Tx M: POST /api/migrations with controls (writes access_events -> L3(S, AL)) AND
    // evidence documents (writes evidence_document_versions -> L3(S, UD)).
    let expected_digest = sha256_prefixed_bytes(FIXTURE_ARCHIVE);
    let mig_path = format!(
        "/api/migrations?workspaceId={workspace}&memberId=operator&requestId=b75c-45c-mig\
         &sourcePlatform=ciso_assistant\
         &fileName=ciso-assistant-backup-full.tar.gz\
         &periodFrom=2026-07-01&periodUntil=2026-10-01\
         &defaultClassification=confidential&defaultNextReviewOn=2027-03-01\
         &expectedArchiveDigest={expected_digest}"
    );
    let mig_app = app.clone();
    let mig_cookie = operator.clone();
    let mig_task = tokio::spawn(async move {
        let (st, _, bytes) = raw_request(
            &mig_app,
            Method::POST,
            &mig_path,
            &mig_cookie,
            Some("application/gzip"),
            FIXTURE_ARCHIVE.to_vec(),
        )
        .await;
        (
            st,
            serde_json::from_slice::<Value>(&bytes).unwrap_or(Value::Null),
        )
    });

    assert!(
        wait_for_pg_blocker(&pool, pid_u, &mig_task).await,
        "platform_migration must acquire L3(S, UD) and block on Tx U before inserting access_events"
    );
    let mig_pid: i32 = sqlx::query_scalar(
        "SELECT l.pid
         FROM pg_locks l
         JOIN pg_locks h
           ON h.locktype = l.locktype
          AND h.classid IS NOT DISTINCT FROM l.classid
          AND h.objid IS NOT DISTINCT FROM l.objid
         WHERE h.pid = $1 AND h.granted AND NOT l.granted AND l.locktype = 'advisory'
         LIMIT 1",
    )
    .bind(pid_u)
    .fetch_one(&pool)
    .await
    .expect("mig_task backend pid must be waiting on Tx U's L3(X, UD) advisory lock");

    // Spawn Tx A: PUT /api/retention/rules/activity_log (requests L3(X, AL)).
    // With `lock_rule_shared(UD)` in place, Tx M has NOT touched L3(S, AL) yet, so Tx A completes
    // `200 OK` immediately while Tx U still holds L3(X, UD). Without `lock_rule_shared(UD)`, Tx M
    // already holds L3(S, AL) from Loop 1, so Tx A blocks behind `mig_pid` in pg_locks!
    let al_app = app.clone();
    let al_cookie = operator.clone();
    let al_ws = workspace.clone();
    let al_task = tokio::spawn(async move {
        send_json(
            &al_app,
            Method::PUT,
            "/api/retention/rules/activity_log",
            &al_cookie,
            Some(json!({
                "workspaceId": al_ws,
                "memberId": "operator",
                "retentionDays": 365,
            })),
        )
        .await
    });

    // Wait deterministically (zero sleeps) until EITHER `al_task` finishes OR `al_task` blocks in
    // `pg_locks` behind `mig_pid` waiting on L3(X, AL).
    let mut al_blocked = false;
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    while std::time::Instant::now() < deadline && !al_task.is_finished() {
        al_blocked = sqlx::query_scalar(
            "SELECT EXISTS (
                 SELECT 1 FROM pg_locks l
                 JOIN pg_locks h
                   ON h.locktype = l.locktype
                  AND h.classid IS NOT DISTINCT FROM l.classid
                  AND h.objid IS NOT DISTINCT FROM l.objid
                 WHERE h.pid = $1 AND h.granted AND NOT l.granted AND l.locktype = 'advisory'
             )",
        )
        .bind(mig_pid)
        .fetch_one(&pool)
        .await
        .unwrap();
        if al_blocked {
            break;
        }
        tokio::task::yield_now().await;
    }

    if al_blocked {
        // Release Tx U cleanly before panicking so no stray transaction lingers in the shared DB.
        let _ = tx_u.rollback().await;
        let _ = al_task.await;
        let _ = mig_task.await;
        panic!("platform_migration must not hold L3(S, AL) while blocked on L3(X, UD)");
    }
    assert!(
        al_task.is_finished(),
        "PUT /api/retention/rules/activity_log must complete while Tx U still holds L3(X, UD)"
    );
    let (al_st, al_resp) = al_task.await.unwrap();
    assert_eq!(al_st, StatusCode::OK, "{al_resp}");

    // Complete Tx U by inserting an access_events row (acquiring L3(S, AL) via trigger, identical to
    // update_rule(UD)'s final record_lifecycle_event) and committing Tx U.
    sqlx::query(
        "INSERT INTO access_events (workspace_id, member_id, kind)
         VALUES ($1, 'operator', 'signed_in')",
    )
    .bind(&workspace)
    .execute(&mut *tx_u)
    .await
    .expect("Tx U access_events insert must not hit 3-way FIFO 40P01 deadlock");
    tx_u.commit().await.unwrap();

    let (mig_st, mig_resp) = mig_task.await.unwrap();
    assert_eq!(mig_st, StatusCode::CREATED, "{mig_resp}");
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL"]
async fn b75d_356_62_period_preview_reversed_checks_vs_update_rule_no_deadlock() {
    let _job_guard = JOB_RUN_ONCE_GUARD.read().await;
    let pool = test_pool().await;
    let (_dir, _store, app) = build_signed_app(pool.clone());
    let workspace = access::random_token().unwrap();
    let operator = sign_in_as(&pool, &app, &workspace, "operator", Role::Operator, &[]).await;

    // Insert `check_z` before `check_a` inside the preview period 2026-01-01..2026-01-31.
    let check_z = "b75d-62-check-z";
    let check_a = "b75d-62-check-a";
    insert_check_with_observation(
        &pool,
        &workspace,
        check_z,
        "2026-01-10T10:00:00Z",
        "z-observation",
    )
    .await;
    insert_check_with_observation(
        &pool,
        &workspace,
        check_a,
        "2026-01-10T11:00:00Z",
        "a-observation",
    )
    .await;
    let digest_z = fetch_check_revision_digest(&app, &operator, check_z).await;
    let digest_a = fetch_check_revision_digest(&app, &operator, check_a).await;

    // Single gate: hold `checks(check_z) FOR SHARE` (compatible with `period::preview`, conflicts
    // with `rules::update_rule(connector_receipts)` `FOR NO KEY UPDATE`).
    let mut tx_gate_z = pool.begin().await.unwrap();
    let pid_z: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *tx_gate_z)
        .await
        .unwrap();
    sqlx::query("SELECT id FROM checks WHERE workspace_id = $1 AND id = $2 FOR SHARE")
        .bind(&workspace)
        .bind(check_z)
        .fetch_one(&mut *tx_gate_z)
        .await
        .unwrap();

    let rule_app = app.clone();
    let rule_cookie = operator.clone();
    let rule_ws = workspace.clone();
    let rule_task = tokio::spawn(async move {
        send_json(
            &rule_app,
            Method::PUT,
            "/api/retention/rules/connector_receipts",
            &rule_cookie,
            Some(json!({
                "workspaceId": rule_ws,
                "memberId": "operator",
                "retentionDays": 365,
            })),
        )
        .await
    });
    assert!(
        wait_for_pg_blocker(&pool, pid_z, &rule_task).await,
        "rules::update_rule(connector_receipts) must lock check_a then block on check_z"
    );

    let rule_pid: i32 = sqlx::query_scalar(
        "SELECT pid FROM pg_locks
         WHERE NOT granted
           AND $1 = ANY(pg_blocking_pids(pid))
         LIMIT 1",
    )
    .bind(pid_z)
    .fetch_one(&pool)
    .await
    .unwrap();

    let preview_task = tokio::spawn(async move {
        send_json(
            &app,
            Method::POST,
            "/api/audit-engagements/period-preview",
            &operator,
            Some(json!({
                "periodFrom": "2026-01-01",
                "periodUntil": "2026-01-31",
                "records": [
                    { "kind": "check", "checkId": check_z, "evidenceRevisionDigest": digest_z },
                    { "kind": "check", "checkId": check_a, "evidenceRevisionDigest": digest_a },
                ],
            })),
        )
        .await
    });
    assert!(
        wait_for_pg_blocker(&pool, rule_pid, &preview_task).await,
        "period::preview must wait on rule_task holding check_a FOR NO KEY UPDATE"
    );

    tx_gate_z.commit().await.unwrap();

    let (rule_res, preview_res) = tokio::join!(rule_task, preview_task);
    let (rule_st, rule_resp) = rule_res.unwrap();
    let (preview_st, preview_resp) = preview_res.unwrap();
    assert_eq!(rule_st, StatusCode::OK, "{rule_resp}");
    assert_eq!(preview_st, StatusCode::OK, "{preview_resp}");
    let records = preview_resp["records"].as_array().unwrap();
    assert_eq!(records.len(), 2, "{preview_resp}");
    assert_eq!(records[0]["record"]["checkId"], check_z, "{preview_resp}");
    assert_eq!(records[0]["status"], "in_period", "{preview_resp}");
    assert_eq!(records[1]["record"]["checkId"], check_a, "{preview_resp}");
    assert_eq!(records[1]["status"], "in_period", "{preview_resp}");
}
