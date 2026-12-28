use open_compliance_core::{evidence_store::queue_removals, scratch_database::ScratchDatabase};

use super::*;

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn ac2_retention_run_deletes_eligible_removes_blobs_skips_held_and_verifies_references() {
    let url = std::env::var(MAIN_DATABASE).unwrap();
    ScratchDatabase::run(
        ScratchDatabase::migrated(&url, &open_compliance_migrations::MIGRATOR),
        "oc_retention_job",
        retention_run_and_scheduled_job,
    )
    .await;
}

async fn retention_run_and_scheduled_job(pool: PgPool) {
    let (_dir, store, app) = build_signed_app(pool.clone());
    let workspace = access::random_token().unwrap();
    let operator = sign_in_as(&pool, &app, &workspace, "operator", Role::Operator, &[]).await;
    let _reviewer = sign_in_as(&pool, &app, &workspace, "auditor", Role::Reviewer, &[]).await;

    let control_id = create_control(
        &app,
        &workspace,
        "operator",
        &operator,
        "ctrl-hold",
        "SOC2-CC6",
    )
    .await;

    // --- Uploaded documents: 1 eligible, 4 held (control pin, open engagement, trust center, legal hold) ---
    let eligible_doc_bytes =
        format!("%PDF-1.7 unique eligible bytes for deletion {workspace}").into_bytes();
    let eligible_doc = upload_document(
        &app,
        &workspace,
        "operator",
        &operator,
        "doc-elig",
        "EligibleDoc",
        "eligible.pdf",
        "application/pdf",
        &eligible_doc_bytes,
    )
    .await;
    let eligible_doc_hex = sha256_hex_bytes(&eligible_doc_bytes);

    let pinned_doc = upload_document(
        &app,
        &workspace,
        "operator",
        &operator,
        "doc-pin",
        "PinnedDoc",
        "pinned.pdf",
        "application/pdf",
        b"%PDF-1.7 unique pinned bytes held by control 002",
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
        "pin-doc-2",
    )
    .await;

    let open_eng_doc = upload_document(
        &app,
        &workspace,
        "operator",
        &operator,
        "doc-eng",
        "OpenEngDoc",
        "open-eng.pdf",
        "application/pdf",
        b"%PDF-1.7 unique bytes held by open engagement 003",
    )
    .await;
    let open_eng_pin = pin_document(
        &app,
        &workspace,
        "operator",
        &operator,
        &control_id,
        &open_eng_doc,
        1,
        "pin-doc-3",
    )
    .await;

    let tc_doc = upload_document(
        &app,
        &workspace,
        "operator",
        &operator,
        "doc-tc",
        "TrustCenterDoc",
        "tc.pdf",
        "application/pdf",
        b"%PDF-1.7 unique bytes held by active trust center 004",
    )
    .await;
    let tc_hex = sha256_hex_bytes(b"%PDF-1.7 unique bytes held by active trust center 004");
    sqlx::query(
        "INSERT INTO trust_center_documents
             (workspace_id, id, document_id, document_version, content_digest,
              public_title, published_by_member_id, request_id)
         VALUES ($1, 'tc-pub-1', $2, 1, $3, 'SOC 2 Report', 'operator', 'tc-req-1')",
    )
    .bind(&workspace)
    .bind(tc_doc.parse::<i64>().unwrap())
    .bind(&tc_hex)
    .execute(&pool)
    .await
    .unwrap();

    // An older version that only a private Trust Center link still opens.
    let shared_bytes = b"%PDF-1.7 unique bytes opened by a private link 006";
    let shared_doc = upload_document(
        &app,
        &workspace,
        "operator",
        &operator,
        "doc-shared",
        "SharedLinkDoc",
        "shared.pdf",
        "application/pdf",
        shared_bytes,
    )
    .await;
    sqlx::query(
        "WITH published AS (
             INSERT INTO trust_center_documents
                 (workspace_id, id, document_id, document_version, content_digest,
                  public_title, access, published_by_member_id, request_id)
             VALUES ($1, 'tc-pub-2', $2, 1, $3, 'Pentest report', 'on_request', 'operator', 'tc-req-2')
             RETURNING id
         ), request AS (
             INSERT INTO trust_center_access_requests
                 (workspace_id, id, requester_name, requester_email, organisation, status,
                  decided_by_member_id, decided_at, expires_at, token_digest, link_issued_at)
             VALUES ($1, repeat('a', 32), 'Ana', 'ana@buyer.example', 'Buyer', 'approved',
                     'operator', now(), now() + interval '30 days', decode(repeat('a', 64), 'hex'), now())
             RETURNING id
         )
         INSERT INTO trust_center_access_request_documents
             (workspace_id, request_id, trust_center_document_id, document_id, document_version, content_digest)
         SELECT $1, request.id, published.id, $4, 1, $5 FROM published, request",
    )
    .bind(&workspace)
    .bind(open_eng_doc.parse::<i64>().unwrap())
    .bind(sha256_hex_bytes(
        b"%PDF-1.7 unique bytes held by open engagement 003",
    ))
    .bind(shared_doc.parse::<i64>().unwrap())
    .bind(sha256_hex_bytes(shared_bytes))
    .execute(&pool)
    .await
    .unwrap();

    let signed_doc = upload_document(
        &app,
        &workspace,
        "operator",
        &operator,
        "doc-signed",
        "SignedLetter",
        "signed.pdf",
        "application/pdf",
        b"%PDF-1.7 unique bytes held as a signed SOC 2 document",
    )
    .await;
    sqlx::query(
        "WITH document AS (
             INSERT INTO soc2_documents (workspace_id, kind, report_type, created_by_member_id, request_id)
             VALUES ($1, 'bridge_letter', 'type2', 'operator', 'signed-letter') RETURNING id
         ), revision AS (
             INSERT INTO soc2_document_revisions (workspace_id, document_id, revision, title, details,
                 sections, revised_by_member_id, request_id, request_digest)
             SELECT $1, id, 1, 'Bridge letter', '{}', '[{}]', 'operator', 'signed-letter',
                    decode(repeat('b', 64), 'hex') FROM document
         ), approval AS (
             INSERT INTO soc2_document_approvals (workspace_id, document_id, revision,
                 approved_by_member_id, single_operator)
             SELECT $1, id, 1, 'operator', true FROM document
         )
         INSERT INTO soc2_document_signed_copies (workspace_id, document_id, revision,
             evidence_document_id, evidence_document_version, added_by_member_id)
         SELECT $1, id, 1, $2, 1, 'operator' FROM document",
    )
    .bind(&workspace)
    .bind(signed_doc.parse::<i64>().unwrap())
    .execute(&pool)
    .await
    .unwrap();

    let held_doc = upload_document(
        &app,
        &workspace,
        "operator",
        &operator,
        "doc-hold",
        "LegalHoldDoc",
        "legal-hold.pdf",
        "application/pdf",
        b"%PDF-1.7 unique bytes held by legal hold 005",
    )
    .await;
    let (status, hold_resp) = send_json(
        &app,
        Method::POST,
        "/api/retention/legal-holds",
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "hold-doc-5",
            "evidenceClass": "uploaded_documents",
            "recordId": format!("{held_doc}:v1"),
            "title": "Litigation Matter 2026-01",
            "reason": "Preserve uploaded evidence pending counsel review",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{hold_resp}");

    // --- Connector receipts: 2 eligible (1 plain + 1 completed engagement w/ github_population), 2 held ---
    insert_check_with_observation(
        &pool,
        &workspace,
        "chk-elig-1",
        "2025-01-10T00:00:00Z",
        "personal.email.elig1@example.com merged PR",
    )
    .await;
    let capture_blob_1 =
        format!(r#"{{"pr":101,"ws":"{workspace}","author":"personal.email.elig1@example.com"}}"#)
            .into_bytes();
    let capture_digest_1 = store.write(capture_blob_1).await.unwrap();
    sqlx::query(
        "INSERT INTO github_change_captures (workspace_id, check_id, record, artifact_digest)
         VALUES ($1, 'chk-elig-1', NULL, $2)",
    )
    .bind(&workspace)
    .bind(&capture_digest_1)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO connector_check_records
             (workspace_id, check_id, provider, rule_id, rule_version, target_id, target_name,
              coverage, coverage_reasons, record)
         VALUES ($1, 'chk-elig-1', 'github', 'change-approval', '1', 'repo-1', 'acme/payroll',
                 'complete', '{}', '{\"email\":\"personal.email.elig1@example.com\"}'::jsonb)",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();

    // Eligible check 2 in a COMPLETED engagement WITH audit_engagement_github_population FK!
    insert_check_with_observation(
        &pool,
        &workspace,
        "chk-elig-pop",
        "2026-01-12T00:00:00Z",
        "pop.author@example.com merged PR #202",
    )
    .await;
    let pop_digest = fetch_check_revision_digest(&app, &operator, "chk-elig-pop").await;

    // Completed engagement selecting chk-elig-pop.
    let (status, completed_eng) = send_json(
        &app,
        Method::POST,
        "/api/audit-engagements",
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "eng-completed",
            "title": "Completed Engagement",
            "periodFrom": "2026-01-01",
            "periodUntil": "2026-01-31",
            "accessStartsOn": "2026-01-01",
            "accessEndsOn": "2999-12-31",
            "reviewerMemberId": "auditor",
            "selections": [
                { "kind": "check", "checkId": "chk-elig-pop", "evidenceRevisionDigest": pop_digest }
            ],
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{completed_eng}");
    let completed_eng_id = completed_eng["id"].as_str().unwrap().to_owned();
    // Attach github capture + population referencing chk-elig-pop on completed engagement.
    let capture_blob_2 =
        format!(r#"{{"pr":202,"ws":"{workspace}","author":"pop.author@example.com"}}"#)
            .into_bytes();
    let capture_digest_2 = store.write(capture_blob_2).await.unwrap();
    sqlx::query(
        "INSERT INTO github_change_captures (workspace_id, check_id, record, artifact_digest)
         VALUES ($1, 'chk-elig-pop', NULL, $2)",
    )
    .bind(&workspace)
    .bind(&capture_digest_2)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO github_collection_checkpoints
             (workspace_id, installation_id, repository_id, checkpoint)
         VALUES ($1, 1, 100, '2026-01-31T00:00:00Z')",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();
    let run_id: i64 = sqlx::query_scalar(
        "INSERT INTO github_collection_runs
             (workspace_id, installation_id, repository_id, window_from, window_until,
              captured, check_ids)
         VALUES ($1, 1, 100, '2026-01-01T00:00:00Z', '2026-01-31T00:00:00Z',
                 1, ARRAY['chk-elig-pop'])
         RETURNING id",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO audit_engagement_github_windows
             (workspace_id, engagement_id, collection_run_id, installation_id, repository_id,
              window_from, window_until, recorded_at, population_count)
         VALUES ($1, $2, $3, 1, 100, '2026-01-01T00:00:00Z', '2026-01-31T00:00:00Z',
                 '2026-01-31T00:00:00Z', 1)",
    )
    .bind(&workspace)
    .bind(&completed_eng_id)
    .bind(run_id)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO audit_engagement_github_population
             (workspace_id, engagement_id, check_id, pull_request, capture_digest)
         VALUES ($1, $2, 'chk-elig-pop', 202, $3)",
    )
    .bind(&workspace)
    .bind(&completed_eng_id)
    .bind(format!("sha256:{capture_digest_2}"))
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO audit_engagement_github_samples
             (workspace_id, engagement_id, check_id, evidence_revision_digest)
         VALUES ($1, $2, 'chk-elig-pop', $3)",
    )
    .bind(&workspace)
    .bind(&completed_eng_id)
    .bind(&pop_digest)
    .execute(&pool)
    .await
    .unwrap();
    complete_engagement(&app, &workspace, "operator", &operator, &completed_eng_id).await;

    // Held check 3 (linked to control) and held check 4 (selected in open engagement).
    insert_check_with_observation(
        &pool,
        &workspace,
        "chk-ctrl-held",
        "2025-01-10T00:00:00Z",
        "held by control link",
    )
    .await;
    let ctrl_chk_digest = fetch_check_revision_digest(&app, &operator, "chk-ctrl-held").await;
    let (status, link_resp) = send_json(
        &app,
        Method::POST,
        &format!("/api/controls/{control_id}/evidence-links"),
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "expectedRevision": 1,
            "checkId": "chk-ctrl-held",
            "evidenceRevisionDigest": ctrl_chk_digest,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{link_resp}");

    insert_check_with_observation(
        &pool,
        &workspace,
        "chk-eng-held",
        "2026-01-12T00:00:00Z",
        "held by open engagement",
    )
    .await;
    let eng_chk_digest = fetch_check_revision_digest(&app, &operator, "chk-eng-held").await;
    let (status, open_eng) = send_json(
        &app,
        Method::POST,
        "/api/audit-engagements",
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "eng-open",
            "title": "Open Engagement",
            "periodFrom": "2026-01-01",
            "periodUntil": "2026-01-31",
            "accessStartsOn": "2026-01-01",
            "accessEndsOn": "2999-12-31",
            "reviewerMemberId": "auditor",
            "selections": [
                { "kind": "check", "checkId": "chk-eng-held", "evidenceRevisionDigest": eng_chk_digest }
            ],
            "documentVersionSelections": [
                { "controlId": control_id, "pinId": open_eng_pin }
            ],
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{open_eng}");
    // Verify open engagement blocker is reported on both open_eng_doc and chk-eng-held.
    let (status, open_doc_status) = send_json(
        &app,
        Method::GET,
        &format!("/api/retention/records/uploaded_documents/{open_eng_doc}:v1/status"),
        &operator,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{open_doc_status}");
    assert!(
        open_doc_status["blockers"]
            .as_array()
            .unwrap()
            .iter()
            .any(|b| b["kind"] == "open_engagement"),
        "expected open_engagement blocker on open_eng_doc: {open_doc_status}"
    );

    // A file attached to an answer in that engagement is held too, also when nothing selects it.
    let answer_doc = upload_document(
        &app,
        &workspace,
        "operator",
        &operator,
        "doc-answer",
        "AnswerDoc",
        "answer.pdf",
        "application/pdf",
        b"%PDF-1.7 unique bytes attached to an audit answer 006",
    )
    .await;
    sqlx::query(
        "WITH request AS (
             INSERT INTO audit_engagement_requests
                 (workspace_id, engagement_id, number, title, detail, requested_by_member_id,
                  requested_by_role)
             VALUES ($1, $2, 1, 'Access list', '', 'auditor', 'reviewer')
             RETURNING workspace_id, id)
         INSERT INTO audit_engagement_request_answers
             (workspace_id, request_id, note, attachment_document_id, attachment_document_version,
              prepared_by_member_id)
         SELECT workspace_id, id, 'Attached', $3, 1, 'operator' FROM request",
    )
    .bind(&workspace)
    .bind(open_eng["id"].as_str().unwrap())
    .bind(answer_doc.parse::<i64>().unwrap())
    .execute(&pool)
    .await
    .unwrap();

    // --- People records: deactivated member, google admin, hr roster ---
    sqlx::query(
        "INSERT INTO workspace_member_profiles
             (workspace_id, member_id, display_name, contact_email, deactivated_at)
         VALUES ($1, 'leaver-1', 'Alice Secret', 'alice.secret@example.com', '2025-01-01T00:00:00Z')",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO gitlab_retrospective_approvals
             (workspace_id, project_id, merge_request_iid, approver_member_id,
              approver_gitlab_username, approver_email, approved_at, reason)
         VALUES ($1, 101, 55, 'leaver-1', 'frank_gl', 'alice.secret@example.com', now(), 'Hotfix')",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();
    // A hold on that approval keeps the member too, because erasing them clears its email.
    let (status, approval_hold) = send_json(
        &app,
        Method::POST,
        "/api/retention/legal-holds",
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "hold-approval-55",
            "evidenceClass": "people_records",
            "recordId": "gitlab_retrospective_approval:101:55",
            "title": "Hold on the approval",
            "reason": "Preserve the approval as it was recorded",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{approval_hold}");
    let approval_hold_id = approval_hold["hold"]["id"].as_str().unwrap();
    let (status, held_member) = send_json(
        &app,
        Method::GET,
        "/api/retention/records/people_records/member:leaver-1/status",
        &operator,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{held_member}");
    assert_eq!(held_member["blockers"][0]["kind"], "legal_hold");
    assert_eq!(held_member["blockers"][0]["id"], approval_hold_id);
    let (status, released) = send_json(
        &app,
        Method::POST,
        &format!("/api/retention/legal-holds/{approval_hold_id}/release"),
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "release-approval-55",
            "reason": "The matter is closed",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{released}");
    sqlx::query(
        "INSERT INTO google_admin_accounts
             (workspace_id, user_id, primary_email, full_name, read_at)
         VALUES ($1, 'gadmin-exp', 'gadmin.secret@example.com', 'Expired Admin', '2025-01-01T00:00:00Z')",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO hr_rosters (workspace_id, provider, as_of, complete, roster)
         VALUES ($1, 'rippling', '2025-01-01T00:00:00Z', true,
                 '{\"employees\":[{\"email\":\"hr.secret@example.com\"}]}'::jsonb)",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();

    // --- Activity log: expired event with companion evidence_lifecycle_event_details row ---
    let old_detail_id: i64 = sqlx::query_scalar(
        "INSERT INTO evidence_lifecycle_event_details
             (workspace_id, evidence_class, target_kind, target_ref, reason, metadata)
         VALUES ($1, 'activity_log', 'retention_rule', 'activity_log', 'Old rule update', '{}'::jsonb)
         RETURNING id",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    let old_event_id: i64 = sqlx::query_scalar(
        "INSERT INTO access_events
             (workspace_id, member_id, kind, lifecycle_event_id, occurred_at)
         VALUES ($1, 'operator', 'retention_rule_updated', $2, '2025-01-01T00:00:00Z')
         RETURNING id",
    )
    .bind(&workspace)
    .bind(old_detail_id)
    .fetch_one(&pool)
    .await
    .unwrap();

    // Configure 1-day retention across all 4 classes and backdate all test docs & checks.
    for class in [
        "connector_receipts",
        "uploaded_documents",
        "people_records",
        "activity_log",
    ] {
        let (status, _) = send_json(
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
        "UPDATE checks
         SET retention_due_at = '2025-01-02T00:00:00Z'
         WHERE workspace_id = $1",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();

    // --- Concurrency test: holding workspace advisory lock causes 409 retention_run_in_progress ---
    {
        let mut lock_tx = pool.begin().await.unwrap();
        let locked: bool = sqlx::query_scalar(
            "SELECT pg_try_advisory_xact_lock(hashtextextended('evidence-retention:' || $1, 0))",
        )
        .bind(&workspace)
        .fetch_one(&mut *lock_tx)
        .await
        .unwrap();
        assert!(locked);

        let (status, conflict_resp) = send_json(
            &app,
            Method::POST,
            "/api/retention/run",
            &operator,
            Some(json!({
                "workspaceId": workspace,
                "memberId": "operator",
                "requestId": "ac2-run-conflict",
                "reason": "Concurrent run should conflict",
            })),
        )
        .await;
        assert_eq!(status, StatusCode::CONFLICT, "{conflict_resp}");
        assert_eq!(conflict_resp["error"], "retention_run_in_progress");
        lock_tx.rollback().await.unwrap();
    }

    // --- Run manual retention across all 4 classes ---
    let (status, run_resp) = send_json(
        &app,
        Method::POST,
        "/api/retention/run",
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "ac2-run-1",
            "reason": "Scheduled quarterly purge",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{run_resp}");
    assert_eq!(
        run_resp["deletedCount"], 7,
        "2 checks + 1 doc + 3 people + 1 event: {run_resp}"
    );
    assert_eq!(
        run_resp["heldCount"], 9,
        "2 checks + 7 docs held: {run_resp}"
    );

    // Verify stored blobs for eligible doc & eligible captures were removed from EvidenceStore!
    assert!(
        store.read(&eligible_doc_hex).await.is_err(),
        "eligible document blob must be removed from EvidenceStore"
    );
    assert!(
        store.read(&capture_digest_1).await.is_err(),
        "deleted capture blob must be removed from EvidenceStore"
    );
    assert!(
        store.read(&capture_digest_2).await.is_err(),
        "scrubbed capture blob must be removed from EvidenceStore"
    );

    // Verify personal fields scrubbed & deleted cleanly.
    let obs_count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM observations
         WHERE workspace_id = $1 AND check_id IN ('chk-elig-1', 'chk-elig-pop')",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(obs_count, 0);

    let ccr_count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM connector_check_records
         WHERE workspace_id = $1 AND check_id = 'chk-elig-1'",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(ccr_count, 0);

    // chk-elig-pop capture was scrubbed (NOT deleted) because audit_engagement_github_population references it!
    let (pop_record, pop_artifact, pop_tomb): (Value, Option<String>, Option<DateTime<Utc>>) =
        sqlx::query_as(
            "SELECT record, artifact_digest, tombstoned_at FROM github_change_captures
             WHERE workspace_id = $1 AND check_id = 'chk-elig-pop'",
        )
        .bind(&workspace)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(pop_record, json!({}));
    assert!(pop_artifact.is_none());
    assert!(pop_tomb.is_some());

    // Reading tombstoned receipt returns 409 evidence_tombstoned (NOT 500!), and re-exporting
    // completed engagement with tombstoned check succeeds with tombstoned marker (NOT 500!).
    let (status, tomb_rev) = send_json(
        &app,
        Method::GET,
        &format!(
            "/api/audit-engagements/{completed_eng_id}/checks/chk-elig-pop/revisions/{pop_digest}"
        ),
        &operator,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{tomb_rev}");
    assert_eq!(tomb_rev["error"], "evidence_tombstoned");

    let (status, reexport_zip) = send_bytes(
        &app,
        Method::POST,
        &format!("/api/audit-engagements/{completed_eng_id}/export"),
        &operator,
        Some(json!({ "workspaceId": workspace, "memberId": "operator" })),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "completed engagement re-export must not 500: {}",
        String::from_utf8_lossy(&reexport_zip)
    );
    let reexport_handoff = read_zip_json(&reexport_zip, "handoff.json");
    assert_eq!(reexport_handoff["checks"][0]["tombstoned"], true);

    // Direct download of tombstoned document returns 409 evidence_tombstoned, while detail keeps digest!
    let (status, tomb_dl) = send_json(
        &app,
        Method::GET,
        &format!("/api/documents/{eligible_doc}/versions/1/download"),
        &operator,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{tomb_dl}");
    assert_eq!(tomb_dl["error"], "evidence_tombstoned");
    let (status, tomb_doc_detail) = send_json(
        &app,
        Method::GET,
        &format!("/api/documents/{eligible_doc}"),
        &operator,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{tomb_doc_detail}");
    assert!(tomb_doc_detail["versions"][0]["tombstonedAt"].is_string());
    assert_eq!(
        tomb_doc_detail["versions"][0]["digest"],
        format!("sha256:{eligible_doc_hex}")
    );

    // People records scrubbed/deleted & orphaned lifecycle detail deleted.
    let (disp, email, prof_tomb): (Option<String>, Option<String>, Option<DateTime<Utc>>) =
        sqlx::query_as(
            "SELECT display_name, contact_email, tombstoned_at FROM workspace_member_profiles
             WHERE workspace_id = $1 AND member_id = 'leaver-1'",
        )
        .bind(&workspace)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert!(disp.is_none() && email.is_none() && prof_tomb.is_some());
    let approval_email: Option<String> = sqlx::query_scalar(
        "SELECT approver_email FROM gitlab_retrospective_approvals
         WHERE workspace_id = $1 AND approver_member_id = 'leaver-1'",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(approval_email, None);

    let orphan_details: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM evidence_lifecycle_event_details
         WHERE workspace_id = $1 AND id = $2",
    )
    .bind(&workspace)
    .bind(old_detail_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(
        orphan_details, 0,
        "orphaned lifecycle detail row must be deleted"
    );

    let old_event_still_there: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM access_events WHERE workspace_id = $1 AND id = $2",
    )
    .bind(&workspace)
    .bind(old_event_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(old_event_still_there, 0);

    // Verify all 7 held documents and both held checks are STILL intact & readable.
    for doc_id in [
        &pinned_doc,
        &open_eng_doc,
        &answer_doc,
        &tc_doc,
        &shared_doc,
        &signed_doc,
        &held_doc,
    ] {
        let (status, _, _) = raw_request(
            &app,
            Method::GET,
            &format!("/api/documents/{doc_id}/versions/1/download"),
            &operator,
            None,
            Vec::new(),
        )
        .await;
        assert_eq!(
            status,
            StatusCode::OK,
            "held doc {doc_id} must remain readable"
        );
    }

    // Verify GET /api/retention/tombstones returns verifiable tombstones.
    let (status, tomb_page) = send_json(
        &app,
        Method::GET,
        "/api/retention/tombstones",
        &operator,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{tomb_page}");
    assert_eq!(tomb_page["tombstones"].as_array().unwrap().len(), 7);

    // --- Startup verify_references check (exact 5-way active reference query from lib.rs!) ---
    let active_digests: Vec<String> = sqlx::query_scalar(
        "SELECT artifact_digest FROM github_change_captures
          WHERE workspace_id = $1 AND artifact_digest IS NOT NULL AND tombstoned_at IS NULL
         UNION SELECT content_digest FROM evidence_document_versions
          WHERE workspace_id = $1 AND tombstoned_at IS NULL
         UNION SELECT content_digest FROM external_finding_report_files
          WHERE workspace_id = $1
         UNION SELECT source_sha256 FROM prowler_scan_imports
          WHERE workspace_id = $1 AND tombstoned_at IS NULL
         UNION SELECT redacted_content_digest FROM evidence_redactions
          WHERE workspace_id = $1 AND redacted_content_digest IS NOT NULL AND tombstoned_at IS NULL",
    )
    .bind(&workspace)
    .fetch_all(&pool)
    .await
    .unwrap();
    store
        .verify_references(active_digests)
        .await
        .expect("startup verify_references must pass after tombstoned blobs are removed");

    // --- Re-collection & re-activation lifecycle (no unique-key crash on second tombstoning!) ---
    sqlx::query(
        "INSERT INTO hr_rosters (workspace_id, provider, as_of, complete, roster)
         VALUES ($1, 'rippling', '2025-02-01T00:00:00Z', true, '{\"employees\":[]}'::jsonb)",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "UPDATE workspace_member_profiles
         SET display_name = 'Alice Returned', contact_email = 'alice2@example.com',
             deactivated_at = '2025-02-01T00:00:00Z', tombstoned_at = NULL
         WHERE workspace_id = $1 AND member_id = 'leaver-1'",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();

    // A pass that deletes a document but, like a server stopped in between, never reaches its file
    // leaves the file listed. The next pass removes it, and keeps a listed file still in use.
    let interrupted_bytes = format!("%PDF-1.7 interrupted removal {workspace}").into_bytes();
    let interrupted_doc = upload_document(
        &app,
        &workspace,
        "operator",
        &operator,
        "doc-interrupted",
        "InterruptedDoc",
        "interrupted.pdf",
        "application/pdf",
        &interrupted_bytes,
    )
    .await;
    let interrupted_hex = sha256_hex_bytes(&interrupted_bytes);
    sqlx::query(
        "UPDATE evidence_document_versions
         SET uploaded_at = '2025-01-01T00:00:00Z', retention_due_at = '2025-01-02T00:00:00Z'
         WHERE workspace_id = $1 AND document_id = $2",
    )
    .bind(&workspace)
    .bind(interrupted_doc.parse::<i64>().unwrap())
    .execute(&pool)
    .await
    .unwrap();
    let listed = async || -> Vec<String> {
        sqlx::query_scalar("SELECT digest FROM evidence_object_removals")
            .fetch_all(&pool)
            .await
            .unwrap()
    };
    let scheduled_deleted = job::run_once(&pool, None, None).await.unwrap();
    assert!(store.read(&interrupted_hex).await.is_ok());
    assert_eq!(listed().await, std::slice::from_ref(&interrupted_hex));
    queue_removals(
        &mut pool.acquire().await.unwrap(),
        std::slice::from_ref(&tc_hex),
    )
    .await
    .unwrap();
    job::run_once(&pool, Some(&store), None).await.unwrap();
    assert!(store.read(&interrupted_hex).await.is_err());
    assert!(store.read(&tc_hex).await.is_ok());
    assert!(listed().await.is_empty());
    assert!(
        scheduled_deleted >= 3,
        "scheduled job must tombstone the document, re-collected hr_roster and re-deactivated member without unique-key crash"
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn tombstoned_checks_keep_readiness_needs_attention_and_my_work_healthy() {
    use std::num::NonZeroU64;

    let pool = test_pool().await;
    let (_dir, _store, app) = build_signed_app(pool.clone());
    let workspace = access::random_token().unwrap();
    let operator = sign_in_as(&pool, &app, &workspace, "operator", Role::Operator, &[]).await;
    let approver = sign_in_as(&pool, &app, &workspace, "approver", Role::Operator, &[]).await;
    let owner = sign_in_as(&pool, &app, &workspace, "owner", Role::Operator, &[]).await;

    let create_failed_pr = |pr_num: u64, repo_name: &'static str| {
        let pool = pool.clone();
        let workspace = workspace.clone();
        async move {
            let snapshot = serde_json::from_value(json!({
                "authorId": 1,
                "mergedAt": "2025-01-01T12:00:00Z",
                "headSha": "abcdabcdabcdabcdabcdabcdabcdabcdabcdabcd",
                "reviewsComplete": true,
                "dismissalHistoryComplete": true,
                "reviews": [],
                "dismissals": []
            }))
            .unwrap();
            let mut tx = pool.begin().await.unwrap();
            let captured = crate::github_store::store_capture(
                &mut tx,
                None,
                &workspace,
                &crate::github_transport::Repository {
                    owner: "acme",
                    name: repo_name,
                },
                NonZeroU64::new(pr_num).unwrap(),
                crate::github_transport::Capture {
                    server: None,
                    repository_id: Some(NonZeroU64::new(700 + pr_num).unwrap()),
                    snapshot,
                    review_failure: None,
                    dismissal_failure: None,
                },
            )
            .await
            .unwrap();
            assert_eq!(captured.outcome, crate::github_approval::Outcome::Failed);
            tx.commit().await.unwrap();
            captured.check_id
        }
    };

    let chk_pending = create_failed_pr(101, "app-pending").await;
    let chk_expired = create_failed_pr(102, "app-expired").await;
    let chk_failed = create_failed_pr(103, "app-failed").await;

    let pending_digest = fetch_check_revision_digest(&app, &operator, &chk_pending).await;
    let expired_digest = fetch_check_revision_digest(&app, &operator, &chk_expired).await;
    let expires_future = (Utc::now() + chrono::Duration::days(1)).to_rfc3339();

    let (status, prop_pending) = send_json(
        &app,
        Method::POST,
        &format!("/api/checks/{chk_pending}/exceptions"),
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "w1-356-4-prop-pending",
            "evidenceRevisionDigest": pending_digest,
            "ownerMemberId": "owner",
            "reasonCode": "RESIDUAL_RISK_WITHIN_APPETITE",
            "reason": "Pending exception on failed check",
            "expiresAt": expires_future,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{prop_pending}");

    let (status, prop_expired) = send_json(
        &app,
        Method::POST,
        &format!("/api/checks/{chk_expired}/exceptions"),
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "w1-356-4-prop-expired",
            "evidenceRevisionDigest": expired_digest,
            "ownerMemberId": "owner",
            "reasonCode": "RESIDUAL_RISK_WITHIN_APPETITE",
            "reason": "Approved exception soon to expire",
            "expiresAt": expires_future,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{prop_expired}");
    let expired_id = prop_expired["exception"]["id"].as_str().unwrap().to_owned();

    let (status, approved) = send_json(
        &app,
        Method::POST,
        &format!("/api/checks/{chk_expired}/exceptions/{expired_id}/decision"),
        &approver,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "approver",
            "requestId": "w1-356-4-approve-expired",
            "evidenceRevisionDigest": expired_digest,
            "decision": "approved",
            "reason": "Approve temporary exception",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{approved}");

    // Backdate approved exception expiry so it appears in expired exceptions.
    sqlx::query(
        "UPDATE check_exception_proposals
         SET proposed_at = statement_timestamp() - interval '2 days',
             expires_at = statement_timestamp() - interval '1 day'
         WHERE workspace_id = $1 AND check_id = $2",
    )
    .bind(&workspace)
    .bind(&chk_expired)
    .execute(&pool)
    .await
    .unwrap();

    // Verify all 3 checks/exceptions show up BEFORE tombstoning across readiness (open & closed),
    // needs-attention, and my-work (operator failed check, owner expired exception, approver
    // pending exception).
    let (status, exc_open_before) = send_json(
        &app,
        Method::GET,
        "/api/workspace/readiness/exceptions?scope=open",
        &operator,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{exc_open_before}");
    assert!(exc_open_before.to_string().contains(&chk_pending));
    assert_eq!(exc_open_before["counts"]["pending"], 1);
    assert_eq!(exc_open_before["counts"]["expired"], 1);

    let (status, exc_closed_before) = send_json(
        &app,
        Method::GET,
        "/api/workspace/readiness/exceptions?scope=closed",
        &operator,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{exc_closed_before}");
    assert!(exc_closed_before.to_string().contains(&chk_expired));

    let (status, attn_before) = send_json(
        &app,
        Method::GET,
        "/api/workspace/readiness/needs-attention",
        &operator,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{attn_before}");
    assert!(attn_before.to_string().contains(&chk_expired));

    let (status, work_op_before) =
        send_json(&app, Method::GET, "/api/my-work", &operator, None).await;
    assert_eq!(status, StatusCode::OK, "{work_op_before}");
    assert!(work_op_before.to_string().contains(&chk_failed));

    let (status, work_owner_before) =
        send_json(&app, Method::GET, "/api/my-work", &owner, None).await;
    assert_eq!(status, StatusCode::OK, "{work_owner_before}");
    assert!(work_owner_before.to_string().contains(&chk_expired));

    let (status, work_approver_before) =
        send_json(&app, Method::GET, "/api/my-work", &approver, None).await;
    assert_eq!(status, StatusCode::OK, "{work_approver_before}");
    assert!(work_approver_before.to_string().contains(&chk_pending));

    // Tombstone all 3 checks via retention run.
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

    sqlx::query(
        "UPDATE checks
         SET checked_at = '2025-01-01T00:00:00Z', retention_due_at = '2025-01-02T00:00:00Z'
         WHERE workspace_id = $1",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();

    let (status, run) = send_json(
        &app,
        Method::POST,
        "/api/retention/run",
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "w1-356-4-run",
            "evidenceClass": "connector_receipts",
            "reason": "Tombstone failed checks",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{run}");
    assert_eq!(run["deletedCount"], 3, "{run}");

    // Every readiness / needs-attention / my-work endpoint must stay 200 OK with zero tombstoned
    // checks resurrected and zero residual readiness counts.
    for (cookie, path) in [
        (&operator, "/api/workspace/readiness/exceptions?scope=open"),
        (
            &operator,
            "/api/workspace/readiness/exceptions?scope=closed",
        ),
        (&operator, "/api/workspace/readiness/needs-attention"),
        (&operator, "/api/my-work"),
        (&owner, "/api/my-work"),
        (&approver, "/api/my-work"),
    ] {
        let (status, body) = send_json(&app, Method::GET, path, cookie, None).await;
        assert_eq!(status, StatusCode::OK, "{path}: {body}");
        let serialized = body.to_string();
        for tombstoned_id in [&chk_pending, &chk_expired, &chk_failed] {
            assert!(
                !serialized.contains(tombstoned_id),
                "{path} leaked tombstoned check {tombstoned_id}: {body}"
            );
        }
        if path.starts_with("/api/workspace/readiness/exceptions") {
            assert_eq!(body["counts"]["pending"], 0, "{path}: {body}");
            assert_eq!(body["counts"]["expired"], 0, "{path}: {body}");
        }
    }
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn recapturing_tombstoned_github_pr_succeeds_without_resurrecting_payload() {
    use std::num::NonZeroU64;

    let pool = test_pool().await;
    let (_dir, store, app) = build_signed_app(pool.clone());
    let workspace = access::random_token().unwrap();
    let operator = sign_in_as(&pool, &app, &workspace, "operator", Role::Operator, &[]).await;

    let repo = crate::github_transport::Repository {
        owner: "acme",
        name: "tombstone-recapture",
    };
    let pr_number = NonZeroU64::new(515).unwrap();

    let first = {
        let mut tx = pool.begin().await.unwrap();
        let stored = crate::github_store::store_capture(
            &mut tx,
            Some(&store),
            &workspace,
            &repo,
            pr_number,
            deterministic_github_capture(),
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
        stored
    };
    let digest: String = sqlx::query_scalar(
        "SELECT artifact_digest FROM github_change_captures
         WHERE workspace_id = $1 AND check_id = $2",
    )
    .bind(&workspace)
    .bind(&first.check_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(store.read(&digest).await.is_ok());

    // Tombstone the check via retention run.
    let (status, _) = send_json(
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
    assert_eq!(status, StatusCode::OK);
    sqlx::query(
        "UPDATE checks
         SET checked_at = '2025-01-01T00:00:00Z', retention_due_at = '2025-01-02T00:00:00Z'
         WHERE workspace_id = $1 AND id = $2",
    )
    .bind(&workspace)
    .bind(&first.check_id)
    .execute(&pool)
    .await
    .unwrap();
    let (status, run) = send_json(
        &app,
        Method::POST,
        "/api/retention/run",
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "w1-356-10-run",
            "evidenceClass": "connector_receipts",
            "reason": "Tombstone GitHub PR check",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{run}");
    assert_eq!(run["deletedCount"], 1, "{run}");
    assert!(store.read(&digest).await.is_err());

    // Re-capturing the tombstoned PR succeeds idempotently without ConflictingRecord and without
    // resurrecting deleted observations, capture metadata, or blob bytes.
    let recapture = {
        let mut tx = pool.begin().await.unwrap();
        let stored = crate::github_store::store_capture(
            &mut tx,
            Some(&store),
            &workspace,
            &repo,
            pr_number,
            deterministic_github_capture(),
        )
        .await
        .expect("re-capturing a tombstoned GitHub PR must not return ConflictingRecord");
        tx.commit().await.unwrap();
        stored
    };
    assert_eq!(recapture.check_id, first.check_id);

    let (tombstoned, obs_count, cap_count): (bool, i64, i64) = sqlx::query_as(
        "SELECT
             (SELECT tombstoned_at IS NOT NULL FROM checks WHERE workspace_id = $1 AND id = $2),
             (SELECT count(*) FROM observations WHERE workspace_id = $1 AND check_id = $2),
             (SELECT count(*) FROM github_change_captures WHERE workspace_id = $1 AND check_id = $2)",
    )
    .bind(&workspace)
    .bind(&first.check_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(tombstoned);
    assert_eq!(obs_count, 0);
    assert_eq!(cap_count, 0);
    assert!(
        store.read(&digest).await.is_err(),
        "re-capturing tombstoned PR must not resurrect deleted blob bytes"
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn b75c_356_46_platform_migration_creates_live_version_when_tombstoned_and_locks_for_share() {
    let pool = test_pool().await;
    let (_dir, store, app) = build_signed_app(pool.clone());
    let workspace = access::random_token().unwrap();
    let operator = sign_in_as(&pool, &app, &workspace, "operator", Role::Operator, &[]).await;

    // Build workspace-unique minimal CISO Assistant backup-full archives per migration run: each
    // run gets a distinct folder name (distinct `archive_digest`, avoiding archive-level replay
    // short-circuiting) while carrying the exact same control/evidence IDs and identical PDF bytes
    // (workspace-unique SHA-256 so `cleanup_unreferenced_blobs` genuinely unlinks the blob after v1
    // is tombstoned even when parallel tests run in the same PostgreSQL database).
    const CTRL_ID: &str = "40000000-0000-4000-8000-000000000001";
    const EV_ID: &str = "50000000-0000-4000-8000-000000000001";
    let unique_pdf = format!("%PDF-1.7\n% b75c-46 unique evidence for {workspace}\n").into_bytes();
    let pdf_sha256 = sha256_hex_bytes(&unique_pdf);
    let v1_path = format!("attachments/evidence-revisions/{EV_ID}_v1_q3-access-review.pdf");
    let run_migration = |app: Router, cookie: String, ws: String, req_id: &str, review_on: &str| {
        let objects = vec![
            json!({
                "model": "core.folder",
                "pk": "10000000-0000-4000-8000-000000000001",
                "fields": { "name": format!("B75C Migration Program {req_id}") }
            }),
            json!({
                "model": "iam.user",
                "pk": "20000000-0000-4000-8000-000000000001",
                "fields": { "email": "operator@northwind.example" }
            }),
            json!({
                "model": "core.appliedcontrol",
                "pk": CTRL_ID,
                "fields": {
                    "ref_id": "AC-01",
                    "name": "Quarterly production access review",
                    "description": "Review privileged production accounts every quarter.",
                    "status": "active",
                    "folder": "10000000-0000-4000-8000-000000000001",
                    "owner": ["20000000-0000-4000-8000-000000000001"],
                    "evidences": [EV_ID]
                }
            }),
            json!({
                "model": "core.evidence",
                "pk": EV_ID,
                "fields": {
                    "name": "Q3 production access review sign-off",
                    "ref_id": "EV-2026-Q3",
                    "owner": ["20000000-0000-4000-8000-000000000001"],
                    "applied_controls": [CTRL_ID],
                    "created_at": "2026-08-15T14:30:00Z"
                }
            }),
            json!({
                "model": "core.evidencerevision",
                "pk": "51000000-0000-4000-8000-000000000001",
                "fields": {
                    "evidence": EV_ID,
                    "version": 1,
                    "original_filename": "q3-access-review.pdf",
                    "attachment_hash": pdf_sha256,
                    "created_at": "2026-08-15T14:30:00Z"
                }
            }),
        ];
        let backup_gz = crate::platform_migration::test_support::gzip_bytes(
            &serde_json::to_vec(&objects).unwrap(),
        );
        let archive_bytes = crate::platform_migration::test_support::build_tar_gz(&[
            ("backup.json.gz", backup_gz.as_slice()),
            (v1_path.as_str(), unique_pdf.as_slice()),
        ]);
        let expected_digest = sha256_prefixed_bytes(&archive_bytes);
        let path = format!(
            "/api/migrations?workspaceId={ws}&memberId=operator&requestId={req_id}\
             &sourcePlatform=ciso_assistant\
             &fileName=ciso-assistant-backup-full.tar.gz\
             &periodFrom=2026-07-01&periodUntil=2026-10-01\
             &defaultClassification=confidential&defaultNextReviewOn={review_on}\
             &expectedArchiveDigest={expected_digest}"
        );
        async move {
            let (st, _, bytes) = raw_request(
                &app,
                Method::POST,
                &path,
                &cookie,
                Some("application/gzip"),
                archive_bytes,
            )
            .await;
            (
                st,
                serde_json::from_slice::<Value>(&bytes).unwrap_or(Value::Null),
            )
        }
    };

    // --- Sub-case A: Tombstone migrated v1, re-run migration -> must create live v2 + restore bytes ---
    let (st, mig1) = run_migration(
        app.clone(),
        operator.clone(),
        workspace.clone(),
        "b75c-46-mig-1",
        "2027-03-01",
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{mig1}");

    let (doc_id, ctrl_id, orig_digest): (i64, i64, String) = sqlx::query_as(
        "SELECT p.document_id, p.control_id, v.content_digest
         FROM control_document_pins p
         JOIN evidence_document_versions v
           ON (v.workspace_id, v.document_id, v.version)
            = (p.workspace_id, p.document_id, p.document_version)
         WHERE p.workspace_id = $1
         ORDER BY p.id ASC LIMIT 1",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();

    let (st, _, orig_bytes) = raw_request(
        &app,
        Method::GET,
        &format!("/api/documents/{doc_id}/versions/1/download"),
        &operator,
        None,
        Vec::new(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(!orig_bytes.is_empty());

    // Revise the control so v1 is no longer pinned to the current revision, then tombstone v1.
    revise_control(
        &app,
        &workspace,
        "operator",
        &operator,
        &ctrl_id.to_string(),
        1,
        "b75c-46-rev-ctrl",
        "Access Control Policy rev 2",
    )
    .await;
    let (st, rule_resp) = send_json(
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
    assert_eq!(st, StatusCode::OK, "{rule_resp}");
    sqlx::query(
        "UPDATE evidence_document_versions
         SET uploaded_at = '2025-01-01T00:00:00Z', retention_due_at = '2025-01-02T00:00:00Z'
         WHERE workspace_id = $1 AND document_id = $2 AND version = 1",
    )
    .bind(&workspace)
    .bind(doc_id)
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
            "requestId": "b75c-46-tombstone-v1",
            "evidenceClass": "uploaded_documents",
            "reason": "Tombstone v1 before re-migration",
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{run_resp}");
    assert_eq!(run_resp["deletedCount"], 1, "{run_resp}");
    assert!(
        store.read(&orig_digest).await.is_err(),
        "blob must be unlinked after v1 is tombstoned"
    );

    // Re-run migration with distinct option (defaultNextReviewOn=2027-03-02) so it re-executes
    // against the existing document whose v1 is now tombstoned.
    let (st, mig2) = run_migration(
        app.clone(),
        operator.clone(),
        workspace.clone(),
        "b75c-46-mig-2",
        "2027-03-02",
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{mig2}");

    let v2_tombstoned: Option<DateTime<Utc>> = sqlx::query_scalar(
        "SELECT tombstoned_at FROM evidence_document_versions
         WHERE workspace_id = $1 AND document_id = $2 AND version = 2",
    )
    .bind(&workspace)
    .bind(doc_id)
    .fetch_one(&pool)
    .await
    .expect("migration must create live v2 when v1 is tombstoned");
    assert!(v2_tombstoned.is_none());

    let pinned_v2: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM control_document_pins
         WHERE workspace_id = $1 AND control_id = $2 AND document_id = $3 AND document_version = 2",
    )
    .bind(&workspace)
    .bind(ctrl_id)
    .bind(doc_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(pinned_v2, 1, "new live v2 must be pinned to the control");

    let (st, _, v2_bytes) = raw_request(
        &app,
        Method::GET,
        &format!("/api/documents/{doc_id}/versions/2/download"),
        &operator,
        None,
        Vec::new(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(v2_bytes, orig_bytes);

    let (st, _, v1_err_bytes) = raw_request(
        &app,
        Method::GET,
        &format!("/api/documents/{doc_id}/versions/1/download"),
        &operator,
        None,
        Vec::new(),
    )
    .await;
    assert_eq!(st, StatusCode::CONFLICT);
    let v1_err: Value = serde_json::from_slice(&v1_err_bytes).unwrap();
    assert_eq!(v1_err["error"], "evidence_tombstoned");

    // --- Sub-case B: pg_locks race — retention holds L2(X, UD), tombstones v2 while mig3 waits ---
    revise_control(
        &app,
        &workspace,
        "operator",
        &operator,
        &ctrl_id.to_string(),
        2,
        "b75c-46-rev-ctrl-3",
        "Access Control Policy rev 3",
    )
    .await;
    sqlx::query(
        "UPDATE evidence_document_versions
         SET uploaded_at = '2025-01-01T00:00:00Z', retention_due_at = '2025-01-02T00:00:00Z'
         WHERE workspace_id = $1 AND document_id = $2 AND version = 2",
    )
    .bind(&workspace)
    .bind(doc_id)
    .execute(&pool)
    .await
    .unwrap();

    let mut tx_ret = pool.begin().await.unwrap();
    let pid_ret: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *tx_ret)
        .await
        .unwrap();
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1, 0))")
        .bind(format!(
            "evidence-retention-lifecycle:{workspace}:uploaded_documents"
        ))
        .execute(&mut *tx_ret)
        .await
        .unwrap();

    let mig3_task = tokio::spawn(run_migration(
        app.clone(),
        operator.clone(),
        workspace.clone(),
        "b75c-46-mig-3",
        "2027-03-03",
    ));

    assert!(
        wait_for_pg_blocker(&pool, pid_ret, &mig3_task).await,
        "platform_migration must acquire L2(S, UD) and wait behind concurrent retention L2(X, UD)"
    );

    let del_v2 = delete_record_to_tombstone(
        &mut tx_ret,
        DeleteRecordParams {
            workspace_id: &workspace,
            evidence_class: EvidenceRetentionClass::UploadedDocuments,
            record_id: &format!("{doc_id}:v2"),
            actor_member_id: "operator",
            trigger: DeletionTrigger::Manual,
            reason: "Concurrent tombstone during migration race",
            dsr_request_id: None,
            verify_due: true,
            check_blockers: true,
        },
    )
    .await
    .unwrap();
    assert!(matches!(del_v2, DeleteRecordOutcome::Deleted(_)));
    tx_ret.commit().await.unwrap();

    let (st, mig3) = mig3_task.await.unwrap();
    assert_eq!(st, StatusCode::CREATED, "{mig3}");

    // Migration saw v2 tombstoned after L2(S, UD) unblocked and created live v3 with bytes!
    let (st, _, v3_bytes) = raw_request(
        &app,
        Method::GET,
        &format!("/api/documents/{doc_id}/versions/3/download"),
        &operator,
        None,
        Vec::new(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(v3_bytes, orig_bytes);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn b75c_356_56_compact_0162_record_ids_handle_max_ado_email_and_canonicality() {
    let pool = test_pool().await;
    let (_dir, _store, app) = build_signed_app(pool.clone());
    let workspace = access::random_token().unwrap();
    let operator = sign_in_as(&pool, &app, &workspace, "operator", Role::Operator, &[]).await;

    // Construct two distinct 254-char emails at the exact `EMAIL_MAX` limit accepted by Azure
    // DevOps (`valid_email`) sharing their first 249 characters.
    let long_email_1 = format!(
        "{}@{}.{}.{}.ex01.com",
        "a".repeat(64),
        "b".repeat(60),
        "c".repeat(60),
        "d".repeat(58),
    );
    let long_email_2 = format!(
        "{}@{}.{}.{}.ex02.com",
        "a".repeat(64),
        "b".repeat(60),
        "c".repeat(60),
        "d".repeat(58),
    );
    assert_eq!(long_email_1.len(), open_compliance_core::limits::EMAIL_MAX);
    assert_eq!(long_email_2.len(), open_compliance_core::limits::EMAIL_MAX);

    // Ingest through the real Azure DevOps connector store helper (`valid_email` path).
    let mut tx = pool.begin().await.unwrap();
    open_compliance_azure_devops::azure_devops::store::record_known_identities_for_test(
        &mut tx,
        &workspace,
        &[
            (
                None,
                Some(long_email_1.as_str()),
                Some(long_email_1.as_str()),
            ),
            (
                None,
                Some(long_email_2.as_str()),
                Some(long_email_2.as_str()),
            ),
            (None, Some("alice@contoso.com"), Some("alice@contoso.com")),
        ],
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();

    let ado_ingested: i64 =
        sqlx::query_scalar("SELECT count(*) FROM azure_devops_identities WHERE workspace_id = $1")
            .bind(&workspace)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(
        ado_ingested, 3,
        "connector must accept both 254-char EMAIL_MAX identities plus short email"
    );

    // Also test a literal `sha256:`-prefixed identity key (collision-free escaping) and a
    // 250-char GitLab username exceeding MAX_RECORD_ID_LEN when prefixed.
    let literal_sha_key = "sha256:literal-key";
    let long_gl_user = "g".repeat(250);
    let old_ts = "2025-01-01T00:00:00Z";
    sqlx::query(
        "INSERT INTO azure_devops_identities
             (workspace_id, identity_key, last_seen_at)
         VALUES ($1, $2, $3::timestamptz)",
    )
    .bind(&workspace)
    .bind(literal_sha_key)
    .bind(old_ts)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO gitlab_project_identities
             (workspace_id, project_id, username_lower, gitlab_user_id, username, last_seen_at)
         VALUES ($1, 77, $2, 9001, $2, $3::timestamptz)",
    )
    .bind(&workspace)
    .bind(&long_gl_user)
    .bind(old_ts)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "UPDATE azure_devops_identities
         SET last_seen_at = $2::timestamptz
         WHERE workspace_id = $1",
    )
    .bind(&workspace)
    .bind(old_ts)
    .execute(&pool)
    .await
    .unwrap();

    let (st, rule) = send_json(
        &app,
        Method::PUT,
        "/api/retention/rules/people_records",
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "retentionDays": 1,
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{rule}");

    let id_1 = format_azure_devops_identity_record_id(&long_email_1);
    let id_2 = format_azure_devops_identity_record_id(&long_email_2);
    let id_short = format_azure_devops_identity_record_id("alice@contoso.com");
    let id_literal = format_azure_devops_identity_record_id(literal_sha_key);
    let id_gl = format_gitlab_identity_record_id(77, &long_gl_user);
    assert!(id_1.starts_with("azure_devops_identity:sha256:"));
    assert_eq!(id_1.len(), 93);
    assert_ne!(id_1, id_2);
    assert_eq!(id_short, "azure_devops_identity:alice@contoso.com");
    assert!(id_literal.starts_with("azure_devops_identity:sha256:"));
    assert!(id_gl.starts_with("gitlab_identity:77:sha256:"));

    // Preview emits every due record ID within MAX_RECORD_ID_LEN (256 chars).
    let (st, preview) = send_json(
        &app,
        Method::GET,
        "/api/retention/preview?evidenceClass=people_records",
        &operator,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{preview}");
    let preview_items = preview["eligible"].as_array().unwrap();
    for item in preview_items {
        let rid = item["recordId"].as_str().unwrap();
        assert!(
            rid.chars().count() <= MAX_RECORD_ID_LEN,
            "preview recordId exceeds MAX_RECORD_ID_LEN: {rid}"
        );
    }
    assert!(
        preview["held"].as_array().unwrap().is_empty(),
        "no holds placed yet: {preview}"
    );
    let preview_ids: BTreeSet<&str> = preview_items
        .iter()
        .filter_map(|item| item["recordId"].as_str())
        .collect();
    assert_eq!(
        preview_ids,
        BTreeSet::from([
            id_1.as_str(),
            id_2.as_str(),
            id_short.as_str(),
            id_literal.as_str(),
            id_gl.as_str(),
        ]),
        "{preview}"
    );

    // Place legal holds on compact `id_2` and plain `id_short`.
    let (st, hold_2) = send_json(
        &app,
        Method::POST,
        "/api/retention/legal-holds",
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "b75c-56-hold-2",
            "evidenceClass": "people_records",
            "recordId": id_2,
            "title": "Hold 254-char ADO identity #2",
            "reason": "Litigation hold on max-length identity",
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{hold_2}");
    let hold_2_id = hold_2["hold"]["id"].as_str().unwrap().to_owned();

    let (st, hold_short) = send_json(
        &app,
        Method::POST,
        "/api/retention/legal-holds",
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "b75c-56-hold-short",
            "evidenceClass": "people_records",
            "recordId": id_short,
            "title": "Hold short ADO identity",
            "reason": "Verify canonicality anti-bypass",
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{hold_short}");

    // Per-record status resolves compact ID and reports the legal hold blocker.
    let (st, status_2) = send_json(
        &app,
        Method::GET,
        &format!("/api/retention/records/people_records/{id_2}/status"),
        &operator,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{status_2}");
    assert!(
        status_2["blockers"]
            .as_array()
            .unwrap()
            .iter()
            .any(|b| b["kind"] == "legal_hold"),
        "{status_2}"
    );

    // Canonicality anti-bypass: targeting short key `"alice@contoso.com"` via hashed `:sha256:`
    // MUST return 404 across status, legal holds, and DSR erasure so holds cannot be bypassed.
    let spoofed_short_hash = format!(
        "azure_devops_identity:sha256:{}",
        sha256_hex(b"alice@contoso.com")
    );
    let (st, spoof_status) = send_json(
        &app,
        Method::GET,
        &format!("/api/retention/records/people_records/{spoofed_short_hash}/status"),
        &operator,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::NOT_FOUND, "{spoof_status}");

    let (st, spoof_hold) = send_json(
        &app,
        Method::POST,
        "/api/retention/legal-holds",
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "b75c-56-spoof-hold",
            "evidenceClass": "people_records",
            "recordId": spoofed_short_hash,
            "title": "Non-canonical hold",
            "reason": "Must reject hashed form for short key",
        })),
    )
    .await;
    assert_eq!(st, StatusCode::NOT_FOUND, "{spoof_hold}");

    let (st, dsr) = send_json(
        &app,
        Method::POST,
        "/api/data-subject-requests",
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "b75c-56-dsr",
            "receivedOn": "2026-01-10",
            "intakeChannel": "email",
            "processingRole": "controller",
            "requesterType": "employee",
            "requestTypes": ["erasure"],
            "summary": "Erase compact ADO identity",
            "ownerMemberId": "operator",
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{dsr}");
    let dsr_id = dsr["request"]["id"].as_str().unwrap();

    let (st, spoof_dsr) = send_json(
        &app,
        Method::POST,
        &format!("/api/data-subject-requests/{dsr_id}/erasure/execute"),
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "b75c-56-dsr-spoof",
            "targets": [{
                "evidenceClass": "people_records",
                "recordId": spoofed_short_hash,
            }],
        })),
    )
    .await;
    assert_eq!(st, StatusCode::NOT_FOUND, "{spoof_dsr}");

    // Retention run deletes unheld `id_1`, `id_literal`, and `id_gl`, leaving held `id_2` and
    // `id_short` intact in PostgreSQL with compact tombstones fitting MAX_RECORD_ID_LEN.
    let (st, run_resp) = send_json(
        &app,
        Method::POST,
        "/api/retention/run",
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "b75c-56-run",
            "evidenceClass": "people_records",
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{run_resp}");
    assert_eq!(run_resp["deletedCount"], 3, "{run_resp}");
    assert_eq!(run_resp["heldCount"], 2, "{run_resp}");

    let remaining_ado: BTreeSet<String> = sqlx::query_scalar(
        "SELECT identity_key FROM azure_devops_identities WHERE workspace_id = $1",
    )
    .bind(&workspace)
    .fetch_all(&pool)
    .await
    .unwrap()
    .into_iter()
    .collect();
    assert_eq!(
        remaining_ado,
        BTreeSet::from(["alice@contoso.com".to_owned(), long_email_2.clone()])
    );
    let remaining_gl: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM gitlab_project_identities WHERE workspace_id = $1",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(remaining_gl, 0);

    let (st, tomb_page) = send_json(
        &app,
        Method::GET,
        "/api/retention/tombstones?evidenceClass=people_records",
        &operator,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{tomb_page}");
    let tomb_ids: BTreeSet<&str> = tomb_page["tombstones"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|t| t["recordId"].as_str())
        .collect();
    assert_eq!(
        tomb_ids,
        BTreeSet::from([id_1.as_str(), id_literal.as_str(), id_gl.as_str()]),
        "{tomb_page}"
    );
    for rid in &tomb_ids {
        assert!(rid.chars().count() <= MAX_RECORD_ID_LEN);
    }

    // Release hold on `id_2` and erase it via DSR using its compact record ID.
    let (st, rel) = send_json(
        &app,
        Method::POST,
        &format!("/api/retention/legal-holds/{hold_2_id}/release"),
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "b75c-56-rel-2",
            "reason": "Release hold before DSR erasure",
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{rel}");

    let (st, dsr_ok) = send_json(
        &app,
        Method::POST,
        &format!("/api/data-subject-requests/{dsr_id}/erasure/execute"),
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "b75c-56-dsr-ok",
            "targets": [{
                "evidenceClass": "people_records",
                "recordId": id_2,
            }],
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{dsr_ok}");
    assert_eq!(dsr_ok["tombstones"][0]["recordId"], id_2, "{dsr_ok}");

    let final_ado: Vec<String> = sqlx::query_scalar(
        "SELECT identity_key FROM azure_devops_identities WHERE workspace_id = $1",
    )
    .bind(&workspace)
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(final_ado, vec!["alice@contoso.com".to_owned()]);
}
