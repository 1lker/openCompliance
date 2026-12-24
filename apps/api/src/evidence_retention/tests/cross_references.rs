use super::*;

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn w2_356_12_code_host_identities_and_prowler_shared_scan_retention_erasure() {
    let _job_guard = job_run_once_turn(false).await;
    let pool = test_pool().await;
    let (_dir, store, app) = build_signed_app(pool.clone());
    let workspace = access::random_token().unwrap();
    let operator = sign_in_as(&pool, &app, &workspace, "operator", Role::Operator, &[]).await;

    // --- Part A: All 6 `0162` code-host identity tables live under people_records (356-47) ---
    let old_ts = "2025-01-01T00:00:00Z";
    sqlx::query(
        "INSERT INTO azure_devops_identities
             (workspace_id, identity_key, identity_id, principal_name, mail_address, last_seen_at)
         VALUES ($1, 'ado-key-1', 'uid-1', 'alice@ado.test', 'alice@ado.test', $2::timestamptz)",
    )
    .bind(&workspace)
    .bind(old_ts)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO azure_devops_pr_authors
             (workspace_id, repository_id, pull_request_id, created_by_id, created_by_unique_name, updated_at)
         VALUES ($1, 'org:proj:repo-1', 42, 'uid-2', 'bob@ado.test', $2::timestamptz)",
    )
    .bind(&workspace)
    .bind(old_ts)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO bitbucket_workspace_identities
             (workspace_id, user_uuid, account_id, display_name, last_seen_at)
         VALUES ($1, '{bb-uuid-1}', 'bb-acc-1', 'Carol BB', $2::timestamptz)",
    )
    .bind(&workspace)
    .bind(old_ts)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO gitlab_project_identities
             (workspace_id, project_id, username_lower, gitlab_user_id, username, last_seen_at)
         VALUES ($1, 101, 'dave', 701, 'Dave', $2::timestamptz)",
    )
    .bind(&workspace)
    .bind(old_ts)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO gitlab_observed_mrs
             (workspace_id, project_id, merge_request_iid, author_user_id, author_username, updated_at)
         VALUES ($1, 101, 55, 702, 'eve', $2::timestamptz)",
    )
    .bind(&workspace)
    .bind(old_ts)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO gitlab_retrospective_approvals
             (workspace_id, project_id, merge_request_iid, approver_member_id,
              approver_gitlab_username, approver_email, approved_at, reason)
         VALUES ($1, 101, 55, 'operator', 'frank_gl', 'frank@gl.test', $2::timestamptz, 'Emergency approval')",
    )
    .bind(&workspace)
    .bind(old_ts)
    .execute(&pool)
    .await
    .unwrap();

    // Negative check (356-47): none of the six `0162` tables are governed by `connector_receipts`.
    let (st, wrong_hold) = send_json(
        &app,
        Method::POST,
        "/api/retention/legal-holds",
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "w2-12-hold-bb-wrong-class",
            "evidenceClass": "connector_receipts",
            "recordId": "bitbucket_identity:{bb-uuid-1}",
            "title": "Wrong class hold",
            "reason": "Must fail under connector_receipts",
        })),
    )
    .await;
    assert_eq!(st, StatusCode::NOT_FOUND, "{wrong_hold}");

    let (st, wrong_status) = send_json(
        &app,
        Method::GET,
        "/api/retention/records/connector_receipts/bitbucket_identity:%7Bbb-uuid-1%7D/status",
        &operator,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::NOT_FOUND, "{wrong_status}");

    // Configure 1-day retention on connector_receipts (also used by Part B Prowler) and prove it
    // neither previews nor deletes any of the six `0162` identity rows.
    let (st, cr_rule) = send_json(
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
    assert_eq!(st, StatusCode::OK, "{cr_rule}");

    let (st, cr_preview) = send_json(
        &app,
        Method::GET,
        "/api/retention/preview?evidenceClass=connector_receipts",
        &operator,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{cr_preview}");
    assert!(
        cr_preview["eligible"].as_array().unwrap().is_empty()
            && cr_preview["held"].as_array().unwrap().is_empty(),
        "0162 rows must not appear in connector_receipts preview: {cr_preview}"
    );

    let (st, cr_run) = send_json(
        &app,
        Method::POST,
        "/api/retention/run",
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "w2-12-run-cr-empty",
            "evidenceClass": "connector_receipts",
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{cr_run}");
    assert_eq!(cr_run["deletedCount"], 0, "{cr_run}");
    assert_eq!(cr_run["heldCount"], 0, "{cr_run}");

    // Hold bitbucket identity under `people_records`; erase azure_devops_pr_author (colon-containing
    // repo id) via DSR under `people_records`.
    let (st, hold) = send_json(
        &app,
        Method::POST,
        "/api/retention/legal-holds",
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "w2-12-hold-bb",
            "evidenceClass": "people_records",
            "recordId": "bitbucket_identity:{bb-uuid-1}",
            "title": "Hold Bitbucket identity",
            "reason": "Audit preservation",
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{hold}");

    let (st, bb_status) = send_json(
        &app,
        Method::GET,
        "/api/retention/records/people_records/bitbucket_identity:%7Bbb-uuid-1%7D/status",
        &operator,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{bb_status}");
    assert!(
        bb_status["blockers"]
            .as_array()
            .unwrap()
            .iter()
            .any(|b| b["kind"] == "legal_hold"),
        "expected legal_hold blocker under people_records: {bb_status}"
    );

    let (st, dsr) = send_json(
        &app,
        Method::POST,
        "/api/data-subject-requests",
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "w2-12-dsr",
            "receivedOn": "2026-01-10",
            "intakeChannel": "email",
            "processingRole": "controller",
            "requesterType": "employee",
            "requestTypes": ["erasure"],
            "summary": "Erase ADO PR author",
            "ownerMemberId": "operator",
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{dsr}");
    let dsr_id = dsr["request"]["id"].as_str().unwrap();

    let (st, wrong_erased) = send_json(
        &app,
        Method::POST,
        &format!("/api/data-subject-requests/{dsr_id}/erasure/execute"),
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "w2-12-dsr-exec-wrong-class",
            "targets": [{
                "evidenceClass": "connector_receipts",
                "recordId": "azure_devops_pr_author:org:proj:repo-1:42",
            }],
        })),
    )
    .await;
    assert_eq!(st, StatusCode::NOT_FOUND, "{wrong_erased}");

    let (st, erased) = send_json(
        &app,
        Method::POST,
        &format!("/api/data-subject-requests/{dsr_id}/erasure/execute"),
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "w2-12-dsr-exec",
            "targets": [{
                "evidenceClass": "people_records",
                "recordId": "azure_devops_pr_author:org:proj:repo-1:42",
            }],
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{erased}");
    assert_eq!(erased["tombstones"].as_array().unwrap().len(), 1);
    assert_eq!(
        erased["tombstones"][0]["evidenceClass"], "people_records",
        "{erased}"
    );

    // Configure 1-day retention on people_records and run: deletes remaining 4 due rows, holds 1!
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

    let (st, pr_preview) = send_json(
        &app,
        Method::GET,
        "/api/retention/preview?evidenceClass=people_records",
        &operator,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{pr_preview}");
    let eligible_ids: BTreeSet<&str> = pr_preview["eligible"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|item| item["recordId"].as_str())
        .collect();
    assert_eq!(
        eligible_ids,
        BTreeSet::from([
            "azure_devops_identity:ado-key-1",
            "gitlab_identity:101:dave",
            "gitlab_mr_author:101:55",
            "gitlab_retrospective_approval:101:55",
        ]),
        "{pr_preview}"
    );
    let held_ids: BTreeSet<&str> = pr_preview["held"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|item| item["recordId"].as_str())
        .collect();
    assert_eq!(
        held_ids,
        BTreeSet::from(["bitbucket_identity:{bb-uuid-1}"]),
        "{pr_preview}"
    );

    // Privacy without these records reads how many are due, not whose they are. A compliance
    // manager's preview stays the operator's.
    let narrow = sign_in_as(
        &pool,
        &app,
        &workspace,
        "narrow",
        Role::Operator,
        &[Preset::Contributor],
    )
    .await;
    sqlx::query(
        "WITH added AS (
            INSERT INTO workspace_custom_roles (workspace_id, name, grants)
            VALUES ($1, 'Narrow', $2) RETURNING id
         )
         UPDATE workspace_members SET custom_role_id = (SELECT id FROM added)
         WHERE workspace_id = $1 AND member_id = 'narrow'",
    )
    .bind(&workspace)
    .bind(json!([{"capability":"privacy","reach":"workspace"}]))
    .execute(&pool)
    .await
    .unwrap();
    let manager = sign_in_as(
        &pool,
        &app,
        &workspace,
        "manager",
        Role::Operator,
        &[Preset::ComplianceManager],
    )
    .await;
    for (cookie, eligible, held) in [
        (&narrow, &json!([]), &json!([])),
        (&manager, &pr_preview["eligible"], &pr_preview["held"]),
    ] {
        let (st, seen) = send_json(
            &app,
            Method::GET,
            "/api/retention/preview?evidenceClass=people_records",
            cookie,
            None,
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{seen}");
        assert_eq!((&seen["eligible"], &seen["held"]), (eligible, held));
        assert_eq!(seen["eligibleCount"], 4, "{seen}");
        assert_eq!(seen["heldCount"], 1, "{seen}");
    }

    let (st, run_id) = send_json(
        &app,
        Method::POST,
        "/api/retention/run",
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "w2-12-run-identities",
            "evidenceClass": "people_records",
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{run_id}");
    assert_eq!(run_id["deletedCount"], 4, "{run_id}");
    assert_eq!(run_id["heldCount"], 1, "{run_id}");
    let bb_left: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM bitbucket_workspace_identities WHERE workspace_id = $1",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(bb_left, 1);
    for emptied_table in [
        "azure_devops_identities",
        "azure_devops_pr_authors",
        "gitlab_project_identities",
        "gitlab_observed_mrs",
        "gitlab_retrospective_approvals",
    ] {
        let count: i64 = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
            "SELECT count(*) FROM {emptied_table} WHERE workspace_id = $1"
        )))
        .bind(&workspace)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(
            count, 0,
            "{emptied_table} must be emptied by people_records retention/DSR"
        );
    }

    // --- Part B: Prowler 0163 shared-scan sibling safety, blob unlinking & 409 evidence_tombstoned ---
    let (st, settings) = send_json(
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
    assert_eq!(st, StatusCode::OK, "{settings}");

    let observed_unix = DateTime::parse_from_rfc3339("2025-01-01T00:00:00Z")
        .unwrap()
        .timestamp();
    let mk_finding = |uid: &str, check_code: &str| {
        json!({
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
        })
    };
    let prowler_bytes = serde_json::to_vec(&vec![
        mk_finding("prowler-f1", "s3_account_level_public_access_blocks"),
        mk_finding("prowler-f2", "s3_bucket_public_access"),
    ])
    .unwrap();
    let prowler_sha = sha256_hex_bytes(&prowler_bytes);

    let (st, _, imp_body) = raw_request(
        &app,
        Method::POST,
        "/api/prowler-imports?fileName=scan.ocsf.json",
        &operator,
        Some("application/json"),
        prowler_bytes.clone(),
    )
    .await;
    let imp: Value = serde_json::from_slice(&imp_body).unwrap();
    assert_eq!(st, StatusCode::CREATED, "{imp}");
    let scan_id = imp["import"]["id"].as_str().unwrap().to_owned();
    assert!(store.read(&prowler_sha).await.is_ok());

    let finding_checks: Vec<String> = sqlx::query_scalar(
        "SELECT check_id FROM prowler_scan_findings
         WHERE workspace_id = $1 AND scan_id = $2
         ORDER BY finding_index ASC",
    )
    .bind(&workspace)
    .bind(scan_id.parse::<i64>().unwrap())
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(finding_checks.len(), 2);

    // Place a legal hold on finding 2's check so finding 1 is tombstoned alone first.
    let (st, hold_p2) = send_json(
        &app,
        Method::POST,
        "/api/retention/legal-holds",
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "w2-12-hold-p2",
            "evidenceClass": "connector_receipts",
            "recordId": finding_checks[1],
            "title": "Hold sibling Prowler finding",
            "reason": "Preserve shared scan until sibling expires",
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{hold_p2}");
    let hold_p2_id = hold_p2["hold"]["id"].as_str().unwrap().to_owned();

    sqlx::query(
        "UPDATE checks SET retention_due_at = '2025-01-02T00:00:00Z'
         WHERE workspace_id = $1 AND id = ANY($2)",
    )
    .bind(&workspace)
    .bind(&finding_checks)
    .execute(&pool)
    .await
    .unwrap();

    // Run 1: finding 1 deleted, sibling finding 2 held -> raw scan payload MUST stay intact!
    let (st, p_run1) = send_json(
        &app,
        Method::POST,
        "/api/retention/run",
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "w2-12-prowler-run-1",
            "evidenceClass": "connector_receipts",
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{p_run1}");
    assert_eq!(p_run1["deletedCount"], 1, "{p_run1}");
    assert!(
        store.read(&prowler_sha).await.is_ok(),
        "shared Prowler scan payload must survive while sibling finding is still active"
    );
    let (st, _, dl_ok) = raw_request(
        &app,
        Method::GET,
        &format!("/api/prowler-imports/{scan_id}/source"),
        &operator,
        None,
        Vec::new(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(dl_ok, prowler_bytes);

    // Release hold on sibling finding 2 -> Run 2 tombstones last finding AND unlinks raw scan blob!
    let (st, _) = send_json(
        &app,
        Method::POST,
        &format!("/api/retention/legal-holds/{hold_p2_id}/release"),
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "w2-12-rel-p2",
            "reason": "Sibling hold released",
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    let (st, p_run2) = send_json(
        &app,
        Method::POST,
        "/api/retention/run",
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "w2-12-prowler-run-2",
            "evidenceClass": "connector_receipts",
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{p_run2}");
    assert_eq!(p_run2["deletedCount"], 1, "{p_run2}");
    assert!(
        store.read(&prowler_sha).await.is_err(),
        "raw Prowler scan payload must be unlinked once last sibling finding is tombstoned"
    );

    // Download and re-import of tombstoned Prowler scan both return 409 evidence_tombstoned!
    let (st, dl_tomb) = send_json(
        &app,
        Method::GET,
        &format!("/api/prowler-imports/{scan_id}/source"),
        &operator,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::CONFLICT, "{dl_tomb}");
    assert_eq!(dl_tomb["error"], "evidence_tombstoned");

    let (st, _, reimp_body) = raw_request(
        &app,
        Method::POST,
        "/api/prowler-imports?fileName=scan.ocsf.json",
        &operator,
        Some("application/json"),
        prowler_bytes,
    )
    .await;
    let reimp: Value = serde_json::from_slice(&reimp_body).unwrap();
    assert_eq!(st, StatusCode::CONFLICT, "{reimp}");
    assert_eq!(reimp["error"], "evidence_tombstoned");
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn w2_356_14_and_16_cross_references_and_full_request_id_replay_matrix() {
    let _job_guard = job_run_once_turn(false).await;
    let pool = test_pool().await;
    let (_dir, _store, app) = build_signed_app(pool.clone());
    let workspace = access::random_token().unwrap();
    let operator = sign_in_as(&pool, &app, &workspace, "operator", Role::Operator, &[]).await;
    let auditor = sign_in_as(&pool, &app, &workspace, "auditor", Role::Reviewer, &[]).await;

    // --- Part A: 356-14 across all 6 cross-reference surfaces ---
    let ctrl_id = create_control(
        &app,
        &workspace,
        "operator",
        &operator,
        "w2-14-ctrl",
        "CC9.1 Cross-Ref",
    )
    .await;
    let doc_unred = upload_document(
        &app,
        &workspace,
        "operator",
        &operator,
        "w2-14-doc-unred",
        "SecretUnredactedDoc",
        "unredacted-secret.pdf",
        "application/pdf",
        format!("%PDF-1.7 unred {workspace}").as_bytes(),
    )
    .await;
    let doc_red_orig = format!("Approver: crossref.secret@example.com\n{workspace}").into_bytes();
    let doc_red = upload_document(
        &app,
        &workspace,
        "operator",
        &operator,
        "w2-14-doc-red",
        "RedactedCrossRefDoc",
        "original-secret-name.txt",
        "text/plain",
        &doc_red_orig,
    )
    .await;
    let (st, doc_red_created) = send_json(
        &app,
        Method::POST,
        &format!("/api/documents/{doc_red}/versions/1/redactions/text"),
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "w2-14-doc-red-1",
            "redactedFields": ["email"],
            "redactTerms": ["crossref.secret@example.com"],
            "reason": "Mask cross-ref document",
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{doc_red_created}");
    let doc_red_digest = doc_red_created["redaction"]["redactedDigest"]
        .as_str()
        .unwrap()
        .to_owned();
    let doc_red_filename = doc_red_created["redaction"]["redactedFileName"]
        .as_str()
        .unwrap()
        .to_owned();

    // Checks: one restricted & unredacted, one restricted & redacted title, one withdrawn.
    sqlx::query(
        "INSERT INTO checks (workspace_id, id, title, description, repository, checked_at, status, rule)
         VALUES
           ($1, 'chk-w2-14-unred', 'SECRET_UNRED_CHECK_TITLE', 'Desc', 'acme/sec', '2026-01-12T00:00:00Z', 'failed', 'okta.admin-mfa'),
           ($1, 'chk-w2-14-red', 'SECRET_BEFORE_REDACT_TITLE', 'Desc', 'acme/sec', '2026-01-12T00:00:00Z', 'failed', 'okta.admin-mfa'),
           ($1, 'chk-w2-14-wd', 'SECRET_WITHDRAWN_TITLE', 'Desc', 'acme/sec', '2026-01-12T00:00:00Z', 'failed', 'okta.admin-mfa')",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();
    let d_unred = fetch_check_revision_digest(&app, &operator, "chk-w2-14-unred").await;
    let d_red = fetch_check_revision_digest(&app, &operator, "chk-w2-14-red").await;
    let d_wd = fetch_check_revision_digest(&app, &operator, "chk-w2-14-wd").await;

    let (st, chk_red_created) = send_json(
        &app,
        Method::POST,
        &format!("/api/checks/chk-w2-14-red/revisions/{d_red}/redactions"),
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "w2-14-chk-red-1",
            "redactedFields": ["title"],
            "reason": "Mask check title for cross-ref",
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{chk_red_created}");

    // Create an exception-eligible failed GitHub PR check (`chk_exc_unred`) inside the engagement
    // period so `POST /api/checks/{id}/exceptions` succeeds cleanly.
    let chk_exc_unred = {
        use std::num::NonZeroU64;
        let snapshot = serde_json::from_value(json!({
            "authorId": 1,
            "mergedAt": "2026-01-12T12:00:00Z",
            "headSha": "efefefefefefefefefefefefefefefefefefefef",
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
                name: "crossref-exc",
            },
            NonZeroU64::new(404).unwrap(),
            crate::github_transport::Capture {
                repository_id: Some(NonZeroU64::new(804).unwrap()),
                snapshot,
                review_failure: None,
                dismissal_failure: None,
            },
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
        captured.check_id
    };
    let d_exc_unred = fetch_check_revision_digest(&app, &operator, &chk_exc_unred).await;

    // Pin both documents to ctrl_id so the restricted engagement selects them directly as well as
    // through vendor/change/incident/nonconformity cross-references!
    let pin_unred = pin_document(
        &app,
        &workspace,
        "operator",
        &operator,
        &ctrl_id,
        &doc_unred,
        1,
        "w2-14-pin-unred",
    )
    .await;
    let pin_red = pin_document(
        &app,
        &workspace,
        "operator",
        &operator,
        &ctrl_id,
        &doc_red,
        1,
        "w2-14-pin-red",
    )
    .await;

    // Create restricted engagement (restricting BOTH document_versions & check_receipts).
    // Creating the engagement first records the canonical review_evidence_receipts rows cleanly.
    let (st, eng_resp) = send_json(
        &app,
        Method::POST,
        "/api/audit-engagements",
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "w2-14-eng",
            "title": "Restricted Cross-Ref Engagement",
            "periodFrom": "2026-01-01",
            "periodUntil": "2026-01-31",
            "accessStartsOn": "2026-01-01",
            "accessEndsOn": "2999-12-31",
            "reviewerMemberId": "auditor",
            "restrictedExportClasses": ["document_versions", "check_receipts"],
            "documentVersionSelections": [
                { "controlId": ctrl_id, "pinId": pin_unred },
                { "controlId": ctrl_id, "pinId": pin_red },
            ],
            "selections": [
                { "kind": "check", "checkId": "chk-w2-14-unred", "evidenceRevisionDigest": d_unred },
                { "kind": "check", "checkId": chk_exc_unred, "evidenceRevisionDigest": d_exc_unred },
                { "kind": "check", "checkId": "chk-w2-14-red", "evidenceRevisionDigest": d_red },
                { "kind": "check", "checkId": "chk-w2-14-wd", "evidenceRevisionDigest": d_wd },
            ],
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{eng_resp}");
    let eng_id = eng_resp["id"].as_str().unwrap().to_owned();
    release_engagement(&app, &workspace, "operator", &operator, &eng_id).await;

    // Seed applicability statement linking chk-w2-14-red and chk-w2-14-wd and bind to engagement.
    let ctrl_num: i64 = ctrl_id.parse().unwrap();
    let stmt_id: i64 = sqlx::query_scalar(
        "INSERT INTO program_applicability_statements
             (workspace_id, title, created_by_member_id, request_id)
         VALUES ($1, 'SoA Cross-Ref', 'operator', 'w2-14-soa')
         RETURNING id",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO applicability_statement_entries
             (workspace_id, statement_id, control_id, control_revision)
         VALUES ($1, $2, $3, 1)",
    )
    .bind(&workspace)
    .bind(stmt_id)
    .bind(ctrl_num)
    .execute(&pool)
    .await
    .unwrap();
    for (link_id, cid, dig) in [
        (1i64, "chk-w2-14-red", &d_red),
        (2i64, "chk-w2-14-wd", &d_wd),
    ] {
        sqlx::query(
            "INSERT INTO applicability_statement_receipt_links
                 (workspace_id, statement_id, control_id, link_id, check_id, evidence_revision_digest)
             VALUES ($1, $2, $3, $4, $5, $6)",
        )
        .bind(&workspace)
        .bind(stmt_id)
        .bind(ctrl_num)
        .bind(link_id)
        .bind(cid)
        .bind(dig)
        .execute(&pool)
        .await
        .unwrap();
    }
    sqlx::query(
        "INSERT INTO audit_engagement_applicability_statements
             (workspace_id, engagement_id, statement_id)
         VALUES ($1, $2, $3)",
    )
    .bind(&workspace)
    .bind(&eng_id)
    .bind(stmt_id)
    .execute(&pool)
    .await
    .unwrap();

    // Withdraw chk-w2-14-wd (and test 356-16 replay & mismatch right here!).
    let wd_chk_path =
        format!("/api/audit-engagements/{eng_id}/checks/chk-w2-14-wd/revisions/{d_wd}/withdraw");
    let wd_chk_body = json!({
        "workspaceId": workspace,
        "memberId": "operator",
        "requestId": "w2-16-wd-chk",
        "reason": "Withdrawn check",
    });
    let (st, wd_chk_1) = send_json(
        &app,
        Method::POST,
        &wd_chk_path,
        &operator,
        Some(wd_chk_body.clone()),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{wd_chk_1}");
    // Exact replay -> 200 OK
    let (st, wd_chk_replay) = send_json(
        &app,
        Method::POST,
        &wd_chk_path,
        &operator,
        Some(wd_chk_body),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{wd_chk_replay}");
    assert_eq!(wd_chk_replay["withdrawnAt"], wd_chk_1["withdrawnAt"]);
    // Mismatched payload with same requestId -> 409 request_id_reused
    let (st, wd_chk_mismatch) = send_json(
        &app,
        Method::POST,
        &wd_chk_path,
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "w2-16-wd-chk",
            "reason": "Different reason",
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CONFLICT, "{wd_chk_mismatch}");
    assert_eq!(wd_chk_mismatch["error"], "request_id_reused");

    // 1) Nonconformities (redacted check title substituted, unredacted check omitted, unredacted eff doc omitted)
    let seed_nc = |req: &str, check_id: &str, eff_doc: Option<&str>| {
        let pool = pool.clone();
        let workspace = workspace.clone();
        let eng_id = eng_id.clone();
        let req = req.to_owned();
        let check_id = check_id.to_owned();
        let eff_doc = eff_doc.map(str::to_owned);
        async move {
            let nc_id: i64 = sqlx::query_scalar(
                "INSERT INTO nonconformities
                     (workspace_id, source_kind, check_id, discovered_on, created_by_member_id, request_id, request_digest)
                 VALUES ($1, 'failed_check', $2, '2026-01-12', 'operator', $3, $4)
                 RETURNING id",
            )
            .bind(&workspace)
            .bind(&check_id)
            .bind(&req)
            .bind(vec![11u8; 32])
            .fetch_one(&pool)
            .await
            .unwrap();
            sqlx::query(
                "INSERT INTO nonconformity_revisions
                     (workspace_id, nonconformity_id, revision, title, description, severity,
                      owner_member_id, due_on, status, revised_by_member_id, request_id, request_digest)
                 VALUES ($1, $2, 1, $3, 'Desc', 'high', 'operator', '2030-01-01', 'open',
                         'operator', $4, $5)",
            )
            .bind(&workspace)
            .bind(nc_id)
            .bind(format!("NC {req}"))
            .bind(format!("{req}-rev"))
            .bind(vec![12u8; 32])
            .execute(&pool)
            .await
            .unwrap();
            if let Some(doc) = eff_doc {
                sqlx::query(
                    "INSERT INTO nonconformity_effectiveness_reviews
                         (workspace_id, nonconformity_id, nonconformity_revision, reviewed_owner_member_id,
                          reviewer_member_id, reviewed_on, outcome, notes, evidence_document_id,
                          evidence_document_version, request_id, request_digest)
                     VALUES ($1, $2, 1, 'operator', 'rev-op', '2026-01-15', 'effective', 'Checked', $3, 1, $4, $5)",
                )
                .bind(&workspace)
                .bind(nc_id)
                .bind(doc.parse::<i64>().unwrap())
                .bind(format!("{req}-eff"))
                .bind(vec![13u8; 32])
                .execute(&pool)
                .await
                .unwrap();
            }
            sqlx::query(
                "INSERT INTO audit_engagement_nonconformities
                     (workspace_id, engagement_id, nonconformity_id, nonconformity_revision)
                 VALUES ($1, $2, $3, 1)",
            )
            .bind(&workspace)
            .bind(&eng_id)
            .bind(nc_id)
            .execute(&pool)
            .await
            .unwrap();
            nc_id
        }
    };
    let nc_red = seed_nc("w2-14-nc-red", "chk-w2-14-red", Some(&doc_unred)).await;
    let nc_unred = seed_nc("w2-14-nc-unred", "chk-w2-14-unred", None).await;
    let nc_wd = seed_nc("w2-14-nc-wd", "chk-w2-14-wd", None).await;

    let (st, nc_red_view) = send_json(
        &app,
        Method::GET,
        &format!("/api/nonconformities/{nc_red}"),
        &auditor,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{nc_red_view}");
    assert_eq!(
        nc_red_view["nonconformity"]["checkSource"]["title"], "[REDACTED]",
        "redacted check title must be substituted on nonconformity read: {nc_red_view}"
    );
    assert!(
        !nc_red_view
            .to_string()
            .contains("SECRET_BEFORE_REDACT_TITLE"),
        "{nc_red_view}"
    );
    assert!(
        !nc_red_view.to_string().contains("SecretUnredactedDoc"),
        "restricted unredacted effectiveness review doc must be omitted: {nc_red_view}"
    );
    for (nc_id, forbidden) in [
        (nc_unred, "SECRET_UNRED_CHECK_TITLE"),
        (nc_wd, "SECRET_WITHDRAWN_TITLE"),
    ] {
        let (st, view) = send_json(
            &app,
            Method::GET,
            &format!("/api/nonconformities/{nc_id}"),
            &auditor,
            None,
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{view}");
        assert!(
            view["nonconformity"]["checkSource"].is_null(),
            "unredacted/withdrawn check source must be omitted: {view}"
        );
        assert!(!view.to_string().contains(forbidden), "{view}");
    }

    // 2) Vendors: restricted unredacted review doc omitted, redacted review doc substitutes filename.
    let (st, v_resp) = send_json(
        &app,
        Method::POST,
        "/api/vendors",
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "w2-14-vendor",
            "name": "CrossRef Vendor",
            "service": "Hosted service",
            "ownerMemberId": "operator",
            "dataShared": "personal",
            "processingRole": "processor",
            "country": "Ireland",
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{v_resp}");
    let vendor_id: i64 = v_resp["vendor"]["id"].as_str().unwrap().parse().unwrap();
    sqlx::query(
        "INSERT INTO vendor_reviews
             (workspace_id, vendor_id, vendor_revision, reviewed_on, reviewer_member_id,
              report_document_id, report_version, questionnaire_document_id, questionnaire_version,
              decision, decision_notes)
         VALUES ($1, $2, 1, '2026-01-10', 'operator', $3, 1, $4, 1, 'continue', 'Reviewed')",
    )
    .bind(&workspace)
    .bind(vendor_id)
    .bind(doc_unred.parse::<i64>().unwrap())
    .bind(doc_red.parse::<i64>().unwrap())
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO audit_engagement_vendors (workspace_id, engagement_id, vendor_id)
         VALUES ($1, $2, $3)",
    )
    .bind(&workspace)
    .bind(&eng_id)
    .bind(vendor_id)
    .execute(&pool)
    .await
    .unwrap();
    let (st, v_aud) = send_json(
        &app,
        Method::GET,
        &format!("/api/vendors/{vendor_id}"),
        &auditor,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{v_aud}");
    let v_str = v_aud.to_string();
    assert!(!v_str.contains("unredacted-secret.pdf"), "{v_aud}");
    assert!(!v_str.contains("original-secret-name.txt"), "{v_aud}");
    assert!(v_str.contains(&doc_red_filename), "{v_aud}");

    // 3) Change records: unredacted doc omitted, redacted doc substitutes filename & digest.
    let change_id: i64 = sqlx::query_scalar(
        "INSERT INTO change_records
             (workspace_id, title, category, change_type, state, requester_member_id, request_id, request_digest)
         VALUES ($1, 'CrossRef Change', 'cloud-console-and-iam', 'normal', 'draft', 'operator', 'w2-14-chg', $2)
         RETURNING id",
    )
    .bind(&workspace)
    .bind(vec![15u8; 32])
    .fetch_one(&pool)
    .await
    .unwrap();
    for doc in [&doc_unred, &doc_red] {
        sqlx::query(
            "INSERT INTO change_record_evidence_documents
                 (workspace_id, change_id, document_id, document_version, linked_by_member_id)
             VALUES ($1, $2, $3, 1, 'operator')",
        )
        .bind(&workspace)
        .bind(change_id)
        .bind(doc.parse::<i64>().unwrap())
        .execute(&pool)
        .await
        .unwrap();
    }
    sqlx::query(
        "INSERT INTO audit_engagement_changes (workspace_id, engagement_id, change_id)
         VALUES ($1, $2, $3)",
    )
    .bind(&workspace)
    .bind(&eng_id)
    .bind(change_id)
    .execute(&pool)
    .await
    .unwrap();
    let (st, chg_aud) = send_json(
        &app,
        Method::GET,
        &format!("/api/changes/{change_id}"),
        &auditor,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{chg_aud}");
    let chg_docs = chg_aud["evidenceDocuments"].as_array().unwrap();
    assert_eq!(chg_docs.len(), 1, "{chg_aud}");
    assert_eq!(chg_docs[0]["fileName"], doc_red_filename, "{chg_aud}");
    assert_eq!(chg_docs[0]["digest"], doc_red_digest, "{chg_aud}");

    // 4) Incidents: restricted unredacted linked doc omitted for reviewer.
    let (st, inc_resp) = send_json(
        &app,
        Method::POST,
        "/api/incidents",
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "w2-14-inc",
            "title": "CrossRef Incident",
            "description": "Incident description",
            "kind": "security",
            "severity": "medium",
            "detectedAt": "2026-01-10T00:00:00Z",
            "ownerMemberId": "operator",
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{inc_resp}");
    let inc_id: i64 = inc_resp["incident"]["id"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();
    for doc in [&doc_unred, &doc_red] {
        sqlx::query(
            "INSERT INTO incident_documents (workspace_id, incident_id, document_id)
             VALUES ($1, $2, $3)",
        )
        .bind(&workspace)
        .bind(inc_id)
        .bind(doc.parse::<i64>().unwrap())
        .execute(&pool)
        .await
        .unwrap();
    }
    sqlx::query(
        "INSERT INTO audit_engagement_incidents
             (workspace_id, engagement_id, incident_id, pinned_by_member_id)
         VALUES ($1, $2, $3, 'operator')",
    )
    .bind(&workspace)
    .bind(&eng_id)
    .bind(inc_id)
    .execute(&pool)
    .await
    .unwrap();
    let (st, inc_aud) = send_json(
        &app,
        Method::GET,
        &format!("/api/incidents/{inc_id}"),
        &auditor,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{inc_aud}");
    let inc_str = inc_aud.to_string();
    assert!(!inc_str.contains("SecretUnredactedDoc"), "{inc_aud}");
    assert!(inc_str.contains("RedactedCrossRefDoc"), "{inc_aud}");

    // 5) Check exceptions coverage: reviewer cannot inspect exceptions on unredacted/withdrawn checks.
    let (st, exc) = send_json(
        &app,
        Method::POST,
        &format!("/api/checks/{chk_exc_unred}/exceptions"),
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "w2-14-exc",
            "evidenceRevisionDigest": d_exc_unred,
            "ownerMemberId": "operator",
            "reasonCode": "RESIDUAL_RISK_WITHIN_APPETITE",
            "reason": "Scheduled fix",
            "expiresAt": (Utc::now() + chrono::Duration::days(30)).to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{exc}");
    let exc_id = exc["exception"]["id"].as_str().unwrap();
    for exc_path in [
        format!("/api/checks/{chk_exc_unred}/exceptions"),
        format!("/api/checks/{chk_exc_unred}/exceptions/earlier"),
        format!("/api/checks/{chk_exc_unred}/exceptions/{exc_id}/covered-runs"),
    ] {
        let (st, body) = send_json(&app, Method::GET, &exc_path, &auditor, None).await;
        assert!(
            st == StatusCode::FORBIDDEN || st == StatusCode::NOT_FOUND,
            "{exc_path} must fail closed for reviewer: {st} {body}"
        );
    }

    // 6) Applicability statement receiptLinks in handoff omits withdrawn check (`chk-w2-14-wd`).
    // First remove unredacted restriction blocks by redacting/withdrawing them so handoff export succeeds.
    let (st, _) = send_json(
        &app,
        Method::POST,
        &format!("/api/audit-engagements/{eng_id}/documents/{doc_unred}/versions/1/withdraw"),
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "reason": "Withdraw unredacted doc before export",
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    for (cid, dig, req) in [
        ("chk-w2-14-unred", d_unred.as_str(), "w2-14-unred-red"),
        (
            chk_exc_unred.as_str(),
            d_exc_unred.as_str(),
            "w2-14-exc-red",
        ),
    ] {
        let (st, resp) = send_json(
            &app,
            Method::POST,
            &format!("/api/checks/{cid}/revisions/{dig}/redactions"),
            &operator,
            Some(json!({
                "workspaceId": workspace,
                "memberId": "operator",
                "requestId": req,
                "redactedFields": ["title"],
                "reason": "Redact before export",
            })),
        )
        .await;
        assert_eq!(st, StatusCode::CREATED, "{cid}: {resp}");
    }
    let (st, zip_bytes) = send_bytes(
        &app,
        Method::POST,
        &format!("/api/audit-engagements/{eng_id}/export"),
        &operator,
        Some(json!({ "workspaceId": workspace, "memberId": "operator" })),
    )
    .await;
    assert_eq!(
        st,
        StatusCode::OK,
        "{}",
        String::from_utf8_lossy(&zip_bytes)
    );
    let handoff = read_zip_json(&zip_bytes, "handoff.json");
    let soa_text = handoff["statementReceiptLinks"].to_string();
    assert!(soa_text.contains("chk-w2-14-red"), "{soa_text}");
    assert!(
        !soa_text.contains("chk-w2-14-wd"),
        "withdrawn check must be omitted from statementReceiptLinks: {soa_text}"
    );

    // --- Part B: 356-16 requestId replay + 409 request_id_reused across remaining POSTs ---
    // 1) POST /api/retention/run replay succeeds (200) EVEN WHILE L1 advisory lock is held!
    let run_body = json!({
        "workspaceId": workspace,
        "memberId": "operator",
        "requestId": "w2-16-run-1",
        "evidenceClass": "uploaded_documents",
        "reason": "Replayable run",
    });
    let (st, run_1) = send_json(
        &app,
        Method::POST,
        "/api/retention/run",
        &operator,
        Some(run_body.clone()),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{run_1}");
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
        let (st, run_replay) = send_json(
            &app,
            Method::POST,
            "/api/retention/run",
            &operator,
            Some(run_body),
        )
        .await;
        assert_eq!(
            st,
            StatusCode::OK,
            "replaying completed retention run must succeed before L1: {run_replay}"
        );
        assert_eq!(run_replay["run"]["id"], run_1["run"]["id"]);
        let (st, run_mismatch) = send_json(
            &app,
            Method::POST,
            "/api/retention/run",
            &operator,
            Some(json!({
                "workspaceId": workspace,
                "memberId": "operator",
                "requestId": "w2-16-run-1",
                "evidenceClass": "connector_receipts",
                "reason": "Tampered class",
            })),
        )
        .await;
        assert_eq!(st, StatusCode::CONFLICT, "{run_mismatch}");
        assert_eq!(run_mismatch["error"], "request_id_reused");
        lock_tx.rollback().await.unwrap();
    }

    // 2) POST /api/retention/legal-holds (place_hold) replay (200) + mismatch (409),
    //    and POST /api/retention/legal-holds/{id}/release replay (200) + mismatch (409)
    let place_hold_body = json!({
        "workspaceId": workspace,
        "memberId": "operator",
        "requestId": "w2-16-hold-1",
        "evidenceClass": "uploaded_documents",
        "title": "Replay hold",
        "reason": "Hold reason",
    });
    let (st, h_resp) = send_json(
        &app,
        Method::POST,
        "/api/retention/legal-holds",
        &operator,
        Some(place_hold_body.clone()),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{h_resp}");
    let h_id = h_resp["hold"]["id"].as_str().unwrap();

    let (st, h_replay) = send_json(
        &app,
        Method::POST,
        "/api/retention/legal-holds",
        &operator,
        Some(place_hold_body),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{h_replay}");
    assert_eq!(h_replay["hold"]["id"], h_id);

    let (st, h_mismatch) = send_json(
        &app,
        Method::POST,
        "/api/retention/legal-holds",
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "w2-16-hold-1",
            "evidenceClass": "uploaded_documents",
            "title": "Modified hold title",
            "reason": "Hold reason",
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CONFLICT, "{h_mismatch}");
    assert_eq!(h_mismatch["error"], "request_id_reused");
    let rel_path = format!("/api/retention/legal-holds/{h_id}/release");
    let rel_body = json!({
        "workspaceId": workspace,
        "memberId": "operator",
        "requestId": "w2-16-rel-1",
        "reason": "Closed cleanly",
    });
    let (st, rel_1) = send_json(
        &app,
        Method::POST,
        &rel_path,
        &operator,
        Some(rel_body.clone()),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{rel_1}");
    let (st, rel_replay) =
        send_json(&app, Method::POST, &rel_path, &operator, Some(rel_body)).await;
    assert_eq!(st, StatusCode::OK, "{rel_replay}");
    assert_eq!(
        rel_replay["hold"]["releasedAt"],
        rel_1["hold"]["releasedAt"]
    );
    let (st, rel_mismatch) = send_json(
        &app,
        Method::POST,
        &rel_path,
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "w2-16-rel-1",
            "reason": "Different release reason",
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CONFLICT, "{rel_mismatch}");
    assert_eq!(rel_mismatch["error"], "request_id_reused");

    // 3) Redaction POSTs: mismatch checked BEFORE RedactionUnchanged & cross-endpoint reuse -> 409 request_id_reused,
    //    and exact replay STILL returns 200 OK even AFTER target is tombstoned!
    let (st, red_mismatch_before_unchanged) = send_json(
        &app,
        Method::POST,
        &format!("/api/documents/{doc_red}/versions/1/redactions/text"),
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "w2-14-doc-red-1",
            "redactedFields": ["email"],
            "redactTerms": ["absent-term-would-be-unchanged"],
            "reason": "Different term",
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CONFLICT, "{red_mismatch_before_unchanged}");
    assert_eq!(red_mismatch_before_unchanged["error"], "request_id_reused");

    // Cross-endpoint reuse of doc redaction requestId on check redaction endpoint -> 409 request_id_reused
    let (st, cross_ep_red) = send_json(
        &app,
        Method::POST,
        &format!("/api/checks/chk-w2-14-red/revisions/{d_red}/redactions"),
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "w2-14-doc-red-1",
            "redactedFields": ["repository"],
            "reason": "Cross endpoint reuse",
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CONFLICT, "{cross_ep_red}");
    assert_eq!(cross_ep_red["error"], "request_id_reused");

    // Tombstone doc_red after completing engagement & superseding ctrl_id rev 1, then replay exact original text redaction -> 200 OK!
    complete_engagement(&app, &workspace, "operator", &operator, &eng_id).await;
    revise_control(
        &app,
        &workspace,
        "operator",
        &operator,
        &ctrl_id,
        1,
        "w2-16-ctrl-rev2",
        "CC9.1 Cross-Ref",
    )
    .await;
    let (st, _) = send_json(
        &app,
        Method::PUT,
        "/api/retention/rules/uploaded_documents",
        &operator,
        Some(json!({ "workspaceId": workspace, "memberId": "operator", "retentionDays": 1 })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    sqlx::query(
        "UPDATE evidence_document_versions
         SET uploaded_at = '2025-01-01T00:00:00Z', retention_due_at = '2025-01-02T00:00:00Z'
         WHERE workspace_id = $1 AND document_id = $2",
    )
    .bind(&workspace)
    .bind(doc_red.parse::<i64>().unwrap())
    .execute(&pool)
    .await
    .unwrap();
    let (st, tomb_run) = send_json(
        &app,
        Method::POST,
        "/api/retention/run",
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "w2-16-tomb-doc-red",
            "evidenceClass": "uploaded_documents",
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{tomb_run}");
    assert_eq!(tomb_run["deletedCount"], 1, "{tomb_run}");

    let (st, replay_after_tomb) = send_json(
        &app,
        Method::POST,
        &format!("/api/documents/{doc_red}/versions/1/redactions/text"),
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "w2-14-doc-red-1",
            "redactedFields": ["email"],
            "redactTerms": ["crossref.secret@example.com"],
            "reason": "Mask cross-ref document",
        })),
    )
    .await;
    assert_eq!(
        st,
        StatusCode::OK,
        "exact redaction replay must return 200 even after target is tombstoned: {replay_after_tomb}"
    );
    assert_eq!(
        replay_after_tomb["redaction"]["id"],
        doc_red_created["redaction"]["id"]
    );

    // 4) File-copy redaction POST (/api/documents/{id}/versions/{version}/redactions):
    //    exact replay (200), mismatch -> 409 request_id_reused, and exact replay after tombstone -> 200!
    let file_red_doc = upload_document(
        &app,
        &workspace,
        "operator",
        &operator,
        "g2-file-red-doc",
        "FileRedReplayDoc",
        "orig.pdf",
        "application/pdf",
        PDF_ORIGINAL,
    )
    .await;
    let file_red_uri = format!(
        "/api/documents/{file_red_doc}/versions/1/redactions?workspaceId={workspace}&memberId=operator\
         &requestId=g2-file-red-1&fileName=clean.pdf&sha256={}&redactedFields=email\
         &reason=Mask%20email",
        sha256_prefixed_bytes(PDF_REDACTED)
    );
    let (st, _, body) = raw_request(
        &app,
        Method::POST,
        &file_red_uri,
        &operator,
        Some("application/pdf"),
        PDF_REDACTED.to_vec(),
    )
    .await;
    let file_red_created: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(st, StatusCode::CREATED, "{file_red_created}");

    let (st, _, body) = raw_request(
        &app,
        Method::POST,
        &file_red_uri,
        &operator,
        Some("application/pdf"),
        PDF_REDACTED.to_vec(),
    )
    .await;
    let file_red_replay: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(st, StatusCode::OK, "{file_red_replay}");
    assert_eq!(
        file_red_replay["redaction"]["id"],
        file_red_created["redaction"]["id"]
    );

    // Mismatched file-copy payload with same requestId -> 409 request_id_reused.
    let file_red_mismatch_uri = format!(
        "/api/documents/{file_red_doc}/versions/1/redactions?workspaceId={workspace}&memberId=operator\
         &requestId=g2-file-red-1&fileName=different.pdf&sha256={}&redactedFields=email\
         &reason=Mask%20email",
        sha256_prefixed_bytes(PDF_SECOND)
    );
    let (st, _, body) = raw_request(
        &app,
        Method::POST,
        &file_red_mismatch_uri,
        &operator,
        Some("application/pdf"),
        PDF_SECOND.to_vec(),
    )
    .await;
    let file_red_mismatch: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(st, StatusCode::CONFLICT, "{file_red_mismatch}");
    assert_eq!(file_red_mismatch["error"], "request_id_reused");

    // Tombstone file_red_doc, then verify exact file-copy replay STILL returns 200 OK while
    // mismatched requestId returns 409 request_id_reused (checked ahead of evidence_tombstoned).
    sqlx::query(
        "UPDATE evidence_document_versions
         SET uploaded_at = '2025-01-01T00:00:00Z', retention_due_at = '2025-01-02T00:00:00Z'
         WHERE workspace_id = $1 AND document_id = $2",
    )
    .bind(&workspace)
    .bind(file_red_doc.parse::<i64>().unwrap())
    .execute(&pool)
    .await
    .unwrap();
    let (st, tomb_file_run) = send_json(
        &app,
        Method::POST,
        "/api/retention/run",
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "g2-tomb-file-red-doc",
            "evidenceClass": "uploaded_documents",
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{tomb_file_run}");
    assert_eq!(tomb_file_run["deletedCount"], 1, "{tomb_file_run}");

    let (st, _, body) = raw_request(
        &app,
        Method::POST,
        &file_red_uri,
        &operator,
        Some("application/pdf"),
        PDF_REDACTED.to_vec(),
    )
    .await;
    let file_red_post_tomb_replay: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(st, StatusCode::OK, "{file_red_post_tomb_replay}");
    assert_eq!(
        file_red_post_tomb_replay["redaction"]["id"],
        file_red_created["redaction"]["id"]
    );

    let (st, _, body) = raw_request(
        &app,
        Method::POST,
        &file_red_mismatch_uri,
        &operator,
        Some("application/pdf"),
        PDF_SECOND.to_vec(),
    )
    .await;
    let file_red_post_tomb_mismatch: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(st, StatusCode::CONFLICT, "{file_red_post_tomb_mismatch}");
    assert_eq!(file_red_post_tomb_mismatch["error"], "request_id_reused");
}
