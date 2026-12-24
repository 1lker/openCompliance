use super::*;

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn ac5_restricted_export_enforces_fail_closed_across_all_reviewer_and_bypass_routes() {
    let pool = test_pool().await;
    let (_dir, _store, app) = build_signed_app(pool.clone());
    let workspace = access::random_token().unwrap();
    let operator = sign_in_as(&pool, &app, &workspace, "operator", Role::Operator, &[]).await;
    let auditor = sign_in_as(&pool, &app, &workspace, "auditor", Role::Reviewer, &[]).await;

    let control_id =
        create_control(&app, &workspace, "operator", &operator, "ctrl-r5", "CC6.1").await;
    let doc_id = upload_document(
        &app,
        &workspace,
        "operator",
        &operator,
        "doc-r5",
        "RestrictedDoc",
        "restricted.pdf",
        "application/pdf",
        PDF_ORIGINAL,
    )
    .await;
    let pin_id = pin_document(
        &app,
        &workspace,
        "operator",
        &operator,
        &control_id,
        &doc_id,
        1,
        "pin-r5",
    )
    .await;
    insert_check_with_observation(
        &pool,
        &workspace,
        "chk-r5",
        "2026-01-12T00:00:00Z",
        "unredacted.email@example.com",
    )
    .await;
    let chk_digest = fetch_check_revision_digest(&app, &operator, "chk-r5").await;

    // Create engagement with restrictedExportClasses enabled BEFORE any redactions exist.
    let (status, eng) = send_json(
        &app,
        Method::POST,
        "/api/audit-engagements",
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "eng-r5",
            "title": "Restricted Audit",
            "periodFrom": "2026-01-01",
            "periodUntil": "2026-01-31",
            "accessStartsOn": "2026-01-01",
            "accessEndsOn": "2999-12-31",
            "reviewerMemberId": "auditor",
            "restrictedExportClasses": ["document_versions", "check_receipts"],
            "selections": [
                { "kind": "check", "checkId": "chk-r5", "evidenceRevisionDigest": chk_digest }
            ],
            "documentVersionSelections": [
                { "controlId": control_id, "pinId": pin_id }
            ],
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{eng}");
    let eng_id = eng["id"].as_str().unwrap().to_owned();
    release_engagement(&app, &workspace, "operator", &operator, &eng_id).await;

    // 1. Export before redaction -> 409 redacted_derivative_required.
    let (status, exp_err) = send_json(
        &app,
        Method::POST,
        &format!("/api/audit-engagements/{eng_id}/export"),
        &operator,
        Some(json!({ "workspaceId": workspace, "memberId": "operator" })),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{exp_err}");
    assert_eq!(exp_err["error"], "redacted_derivative_required");

    // 2. Reviewer download & check read before redaction -> 403 unredacted_export_restricted
    //    AND denial MUST be persisted in access_events!
    let (status, dl_err) = send_json(
        &app,
        Method::GET,
        &format!("/api/audit-engagements/{eng_id}/documents/{doc_id}/versions/1/download"),
        &auditor,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{dl_err}");
    assert_eq!(dl_err["error"], "unredacted_export_restricted");

    let (status, chk_err) = send_json(
        &app,
        Method::GET,
        &format!("/api/audit-engagements/{eng_id}/checks/chk-r5/revisions/{chk_digest}"),
        &auditor,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{chk_err}");
    assert_eq!(chk_err["error"], "unredacted_export_restricted");

    let denied_before: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM access_events
         WHERE workspace_id = $1 AND kind = 'audit_record_access_denied' AND member_id = 'auditor'",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(
        denied_before, 2,
        "denials must be committed to access_events"
    );

    // 3. Create redacted derivatives for both document and check.
    let file_red_uri = format!(
        "/api/documents/{doc_id}/versions/1/redactions?workspaceId={workspace}&memberId=operator\
         &requestId=r5-doc-red&fileName=restricted-redacted.pdf&sha256={}\
         &redactedFields=personal_email&reason=Prepare%20redacted%20copy",
        sha256_prefixed_bytes(PDF_REDACTED)
    );
    let (status, _, _) = raw_request(
        &app,
        Method::POST,
        &file_red_uri,
        &operator,
        Some("application/pdf"),
        PDF_REDACTED.to_vec(),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);

    let (status, chk_red) = send_json(
        &app,
        Method::POST,
        &format!("/api/checks/chk-r5/revisions/{chk_digest}/redactions"),
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "r5-chk-red",
            "redactedFields": ["observations.detail"],
            "reason": "Mask observation detail",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{chk_red}");

    // 4. Reviewer now receives ONLY redacted derivatives on engagement routes.
    let (status, headers, bytes) = raw_request(
        &app,
        Method::GET,
        &format!("/api/audit-engagements/{eng_id}/documents/{doc_id}/versions/1/download"),
        &auditor,
        None,
        Vec::new(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(bytes, PDF_REDACTED);
    assert_eq!(headers["x-content-redacted"], "true");

    let (status, chk_view) = send_json(
        &app,
        Method::GET,
        &format!("/api/audit-engagements/{eng_id}/checks/chk-r5/revisions/{chk_digest}"),
        &auditor,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{chk_view}");
    assert_eq!(chk_view["redacted"], true);
    assert!(
        !chk_view
            .to_string()
            .contains("unredacted.email@example.com")
    );
    assert_eq!(
        chk_view["evidenceRevisionDigest"],
        chk_red["redaction"]["redactedDigest"]
    );

    // 5. EVERY bypass route & `?variant=original` MUST return 403 for Reviewer!
    let (status, orig_doc_err) = send_json(
        &app,
        Method::GET,
        &format!(
            "/api/audit-engagements/{eng_id}/documents/{doc_id}/versions/1/download?variant=original"
        ),
        &auditor,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{orig_doc_err}");
    assert_eq!(orig_doc_err["error"], "unredacted_export_restricted");

    let (status, orig_chk_err) = send_json(
        &app,
        Method::GET,
        &format!(
            "/api/audit-engagements/{eng_id}/checks/chk-r5/revisions/{chk_digest}?variant=original"
        ),
        &auditor,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{orig_chk_err}");
    assert_eq!(orig_chk_err["error"], "unredacted_export_restricted");

    // Direct document download (OWN_CONTROLS only) -> 403.
    let (status, direct_doc_err) = send_json(
        &app,
        Method::GET,
        &format!("/api/documents/{doc_id}/versions/1/download"),
        &auditor,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{direct_doc_err}");

    // All 6 direct check read / review / export routes -> 403 unredacted_export_restricted!
    for (method, path, body) in [
        (Method::GET, "/api/checks/chk-r5".to_owned(), None),
        (
            Method::POST,
            "/api/checks/chk-r5/export".to_owned(),
            Some(json!({ "workspaceId": workspace, "memberId": "auditor" })),
        ),
        (
            Method::POST,
            "/api/checks/chk-r5/bundle".to_owned(),
            Some(json!({ "workspaceId": workspace, "memberId": "auditor" })),
        ),
        (
            Method::POST,
            "/api/checks/chk-r5/connector-record".to_owned(),
            Some(json!({ "workspaceId": workspace, "memberId": "auditor" })),
        ),
        (Method::GET, "/api/checks/chk-r5/review".to_owned(), None),
        (
            Method::GET,
            format!("/api/checks/chk-r5/review/revisions/{chk_digest}"),
            None,
        ),
        (
            Method::POST,
            "/api/checks/chk-r5/review/disposition".to_owned(),
            Some(json!({
                "workspaceId": workspace,
                "memberId": "auditor",
                "requestId": "ac5-disp-bypass",
                "evidenceRevisionDigest": chk_digest,
                "disposition": "accepted",
                "rationale": "Should be denied on restricted check",
            })),
        ),
        (
            Method::POST,
            "/api/checks/chk-r5/review/follow-ups".to_owned(),
            Some(json!({
                "workspaceId": workspace,
                "memberId": "auditor",
                "requestId": "ac5-fu-bypass",
                "evidenceRevisionDigest": chk_digest,
                "prompt": "Should be denied on restricted check",
            })),
        ),
        (
            Method::POST,
            "/api/checks/chk-r5/review/follow-ups/1/resolve".to_owned(),
            Some(json!({
                "workspaceId": workspace,
                "memberId": "auditor",
                "requestId": "ac5-resolve-bypass",
                "evidenceRevisionDigest": chk_digest,
                "resolutionNote": "Should be denied on restricted check",
            })),
        ),
    ] {
        let (status, err) = send_json(&app, method.clone(), &path, &auditor, body).await;
        assert_eq!(
            status,
            StatusCode::FORBIDDEN,
            "bypass route {method} {path} must return 403 for reviewer: {err}"
        );
        assert_eq!(
            err["error"], "unredacted_export_restricted",
            "bypass route {method} {path}: {err}"
        );
    }

    // 6. Export now succeeds and embeds ONLY redacted derivatives.
    let (status, zip_bytes) = send_bytes(
        &app,
        Method::POST,
        &format!("/api/audit-engagements/{eng_id}/export"),
        &auditor,
        Some(json!({ "workspaceId": workspace, "memberId": "auditor" })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let handoff = read_zip_json(&zip_bytes, "handoff.json");
    assert!(!handoff.to_string().contains("unredacted.email@example.com"));
    assert_eq!(handoff["redactions"].as_array().unwrap().len(), 2);

    // 7. PUT /api/audit-engagements/{id}/export-restrictions works while open, 409 once completed or when the
    // restrictions are no longer the ones that were read.
    let (status, refused) = send_json(
        &app,
        Method::PUT,
        &format!("/api/audit-engagements/{eng_id}/export-restrictions"),
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "restrictedExportClasses": ["document_versions"],
            "expectedExportClasses": [],
            "reason": "Made before the restrictions were set",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{refused}");
    assert_eq!(refused["error"], "revision_changed");
    let (status, updated) = send_json(
        &app,
        Method::PUT,
        &format!("/api/audit-engagements/{eng_id}/export-restrictions"),
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "restrictedExportClasses": ["document_versions"],
            "reason": "Relax check restriction after counsel approval",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{updated}");
    assert_eq!(
        updated["restrictedExportClasses"],
        json!(["document_versions"])
    );

    complete_engagement(&app, &workspace, "operator", &operator, &eng_id).await;
    let (status, closed_err) = send_json(
        &app,
        Method::PUT,
        &format!("/api/audit-engagements/{eng_id}/export-restrictions"),
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "restrictedExportClasses": [],
            "reason": "Attempt change after completion",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{closed_err}");
    assert_eq!(closed_err["error"], "engagement_closed");
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn challenger_p0_2_draft_and_expired_engagements_never_bypass_guard_or_leak_drafts() {
    let pool = test_pool().await;
    let (_dir, _store, app) = build_signed_app(pool.clone());
    let workspace = access::random_token().unwrap();
    let operator = sign_in_as(&pool, &app, &workspace, "operator", Role::Operator, &[]).await;
    let reviewer = sign_in_as(&pool, &app, &workspace, "reviewer", Role::Reviewer, &[]).await;

    insert_check_with_observation(
        &pool,
        &workspace,
        "chk-p02-main",
        "2026-01-12T00:00:00Z",
        "sensitive.p02@example.com",
    )
    .await;
    insert_check_with_observation(
        &pool,
        &workspace,
        "chk-p02-draft",
        "2026-01-12T00:00:00Z",
        "draft.only@example.com",
    )
    .await;

    // Grant direct review access ONLY to chk-p02-main (not chk-p02-draft).
    sqlx::query(
        "INSERT INTO review_grants (workspace_id, member_id, check_id)
         VALUES ($1, 'reviewer', 'chk-p02-main')",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();

    let main_digest = fetch_check_revision_digest(&app, &operator, "chk-p02-main").await;
    let draft_digest = fetch_check_revision_digest(&app, &operator, "chk-p02-draft").await;

    // Engagement A: open, released, RESTRICTED on check_receipts.
    let (status, eng_a) = send_json(
        &app,
        Method::POST,
        "/api/audit-engagements",
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "p02-eng-a",
            "title": "Restricted Open Engagement A",
            "periodFrom": "2026-01-01",
            "periodUntil": "2026-01-31",
            "accessStartsOn": "2026-01-01",
            "accessEndsOn": "2999-12-31",
            "reviewerMemberId": "reviewer",
            "selections": [{
                "kind": "check",
                "checkId": "chk-p02-main",
                "evidenceRevisionDigest": main_digest,
            }],
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{eng_a}");
    let eng_a_id = eng_a["id"].as_str().unwrap().to_owned();
    release_engagement(&app, &workspace, "operator", &operator, &eng_a_id).await;
    let (status, _) = send_json(
        &app,
        Method::PUT,
        &format!("/api/audit-engagements/{eng_a_id}/export-restrictions"),
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "restrictedExportClasses": ["check_receipts"],
            "reason": "Require redacted checks",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // Engagement B: UNRELEASED DRAFT unrestricted selecting chk-p02-main.
    let (status, eng_b) = send_json(
        &app,
        Method::POST,
        "/api/audit-engagements",
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "p02-eng-b",
            "title": "Unreleased Draft Unrestricted B",
            "periodFrom": "2026-01-01",
            "periodUntil": "2026-01-31",
            "accessStartsOn": "2026-01-01",
            "accessEndsOn": "2999-12-31",
            "reviewerMemberId": "reviewer",
            "selections": [{
                "kind": "check",
                "checkId": "chk-p02-main",
                "evidenceRevisionDigest": main_digest,
            }],
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{eng_b}");

    // Engagement C: RELEASED unrestricted, but EXPIRED access window.
    let (status, eng_c) = send_json(
        &app,
        Method::POST,
        "/api/audit-engagements",
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "p02-eng-c",
            "title": "Expired Window Unrestricted C",
            "periodFrom": "2026-01-01",
            "periodUntil": "2026-01-31",
            "accessStartsOn": "2026-01-01",
            "accessEndsOn": "2999-12-31",
            "reviewerMemberId": "reviewer",
            "selections": [{
                "kind": "check",
                "checkId": "chk-p02-main",
                "evidenceRevisionDigest": main_digest,
            }],
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{eng_c}");
    let eng_c_id = eng_c["id"].as_str().unwrap().to_owned();
    release_engagement(&app, &workspace, "operator", &operator, &eng_c_id).await;
    sqlx::query(
        "UPDATE audit_engagements
         SET access_starts_on = DATE '2020-01-01', access_ends_on = DATE '2020-01-31'
         WHERE workspace_id = $1 AND id = $2",
    )
    .bind(&workspace)
    .bind(&eng_c_id)
    .execute(&pool)
    .await
    .unwrap();

    // Neither draft B nor expired C may bypass restricted open engagement A.
    let (status, get_denied) = send_json(
        &app,
        Method::GET,
        "/api/checks/chk-p02-main",
        &reviewer,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{get_denied}");
    assert_eq!(get_denied["error"], "unredacted_export_restricted");

    let (status, export_denied) = send_json(
        &app,
        Method::POST,
        "/api/checks/chk-p02-main/export",
        &reviewer,
        Some(json!({ "workspaceId": workspace })),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{export_denied}");
    assert_eq!(export_denied["error"], "unredacted_export_restricted");

    // Draft existence oracle: chk-p02-draft is ONLY in unreleased restricted draft D (no grant).
    let (status, eng_d) = send_json(
        &app,
        Method::POST,
        "/api/audit-engagements",
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "p02-eng-d",
            "title": "Unreleased Restricted Draft D",
            "periodFrom": "2026-01-01",
            "periodUntil": "2026-01-31",
            "accessStartsOn": "2026-01-01",
            "accessEndsOn": "2999-12-31",
            "reviewerMemberId": "reviewer",
            "selections": [
                {
                    "kind": "check",
                    "checkId": "chk-p02-draft",
                    "evidenceRevisionDigest": draft_digest
                }
            ],
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{eng_d}");
    let eng_d_id = eng_d["id"].as_str().unwrap().to_owned();
    let (status, _) = send_json(
        &app,
        Method::PUT,
        &format!("/api/audit-engagements/{eng_d_id}/export-restrictions"),
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "restrictedExportClasses": ["check_receipts"],
            "reason": "Draft restriction before release",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let (status, draft_probe) = send_json(
        &app,
        Method::GET,
        "/api/checks/chk-p02-draft",
        &reviewer,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{draft_probe}");
    assert_eq!(draft_probe["error"], "not_found");

    let draft_denials: i64 = sqlx::query_scalar(
        "SELECT count(*)
         FROM access_events e
         JOIN evidence_lifecycle_event_details d
           ON (d.workspace_id, d.id) = (e.workspace_id, e.lifecycle_event_id)
         WHERE e.workspace_id = $1
           AND e.kind = 'audit_record_access_denied'
           AND d.target_ref = 'chk-p02-draft'",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(
        draft_denials, 0,
        "unreleased draft probe must emit zero audit_record_access_denied events"
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn ended_or_removed_engagement_never_fails_open_via_review_grants() {
    let pool = test_pool().await;
    let (_dir, _store, app) = build_signed_app(pool.clone());
    let workspace = access::random_token().unwrap();
    let operator = sign_in_as(&pool, &app, &workspace, "operator", Role::Operator, &[]).await;
    let auditor = sign_in_as(&pool, &app, &workspace, "auditor", Role::Reviewer, &[]).await;

    let all_checks = [
        "chk-356-7-standalone",
        "chk-356-7-revoked",
        "chk-356-7-completed",
        "chk-356-7-expired-restr",
        "chk-356-7-expired-plain",
        "chk-356-7-removed",
        "chk-356-7-draft",
        "chk-356-7-overlap",
    ];
    for id in all_checks {
        insert_check_with_observation(
            &pool,
            &workspace,
            id,
            "2026-01-12T00:00:00Z",
            &format!("Detail for {id}"),
        )
        .await;
    }

    // Grant review_grants on every check EXCEPT chk-356-7-draft (unreleased draft without grant).
    // chk-356-7-standalone is NOT in any engagement so auditor's session stays active throughout.
    for id in all_checks {
        if id == "chk-356-7-draft" {
            continue;
        }
        sqlx::query(
            "INSERT INTO review_grants (workspace_id, member_id, check_id)
             VALUES ($1, 'auditor', $2)",
        )
        .bind(&workspace)
        .bind(id)
        .execute(&pool)
        .await
        .unwrap();
    }

    let create_eng = |req_id: &str, title: &str, check_id: &str, digest: &str| {
        let app = app.clone();
        let workspace = workspace.clone();
        let operator = operator.clone();
        let req_id = req_id.to_owned();
        let title = title.to_owned();
        let check_id = check_id.to_owned();
        let digest = digest.to_owned();
        async move {
            let (status, eng) = send_json(
                &app,
                Method::POST,
                "/api/audit-engagements",
                &operator,
                Some(json!({
                    "workspaceId": workspace,
                    "memberId": "operator",
                    "requestId": req_id,
                    "title": title,
                    "periodFrom": "2026-01-01",
                    "periodUntil": "2026-01-31",
                    "accessStartsOn": "2026-01-01",
                    "accessEndsOn": "2999-12-31",
                    "reviewerMemberId": "auditor",
                    "selections": [{
                        "kind": "check",
                        "checkId": check_id,
                        "evidenceRevisionDigest": digest,
                    }],
                })),
            )
            .await;
            assert_eq!(status, StatusCode::CREATED, "{eng}");
            eng["id"].as_str().unwrap().to_owned()
        }
    };

    let restrict = |eng_id: &str| {
        let app = app.clone();
        let workspace = workspace.clone();
        let operator = operator.clone();
        let eng_id = eng_id.to_owned();
        async move {
            let (status, resp) = send_json(
                &app,
                Method::PUT,
                &format!("/api/audit-engagements/{eng_id}/export-restrictions"),
                &operator,
                Some(json!({
                    "workspaceId": workspace,
                    "memberId": "operator",
                    "restrictedExportClasses": ["check_receipts"],
                    "reason": "Restrict check receipts",
                })),
            )
            .await;
            assert_eq!(status, StatusCode::OK, "{resp}");
        }
    };

    let d_revoked = fetch_check_revision_digest(&app, &operator, "chk-356-7-revoked").await;
    let d_completed = fetch_check_revision_digest(&app, &operator, "chk-356-7-completed").await;
    let d_exp_restr = fetch_check_revision_digest(&app, &operator, "chk-356-7-expired-restr").await;
    let d_exp_plain = fetch_check_revision_digest(&app, &operator, "chk-356-7-expired-plain").await;
    let d_removed = fetch_check_revision_digest(&app, &operator, "chk-356-7-removed").await;
    let d_draft = fetch_check_revision_digest(&app, &operator, "chk-356-7-draft").await;
    let d_overlap = fetch_check_revision_digest(&app, &operator, "chk-356-7-overlap").await;

    // 1. Revoked engagement
    let eng_revoked = create_eng("w1-7-rev", "Revoked Eng", "chk-356-7-revoked", &d_revoked).await;
    restrict(&eng_revoked).await;
    release_engagement(&app, &workspace, "operator", &operator, &eng_revoked).await;
    let (status, _) = send_json(
        &app,
        Method::POST,
        &format!("/api/audit-engagements/{eng_revoked}/revoke"),
        &operator,
        Some(json!({ "workspaceId": workspace, "memberId": "operator" })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // 2. Completed engagement
    let eng_completed = create_eng(
        "w1-7-comp",
        "Completed Eng",
        "chk-356-7-completed",
        &d_completed,
    )
    .await;
    restrict(&eng_completed).await;
    release_engagement(&app, &workspace, "operator", &operator, &eng_completed).await;
    complete_engagement(&app, &workspace, "operator", &operator, &eng_completed).await;

    // 3. Expired engagement (restricted) — review_grants still exists in DB!
    let eng_exp_restr = create_eng(
        "w1-7-exp-r",
        "Expired Restricted Eng",
        "chk-356-7-expired-restr",
        &d_exp_restr,
    )
    .await;
    restrict(&eng_exp_restr).await;
    release_engagement(&app, &workspace, "operator", &operator, &eng_exp_restr).await;
    sqlx::query(
        "UPDATE audit_engagements
         SET access_ends_on = (now() AT TIME ZONE 'UTC')::date - 1
         WHERE workspace_id = $1 AND id = $2",
    )
    .bind(&workspace)
    .bind(&eng_exp_restr)
    .execute(&pool)
    .await
    .unwrap();

    // 4. Expired engagement (unrestricted) — review_grants still exists in DB!
    let eng_exp_plain = create_eng(
        "w1-7-exp-p",
        "Expired Plain Eng",
        "chk-356-7-expired-plain",
        &d_exp_plain,
    )
    .await;
    release_engagement(&app, &workspace, "operator", &operator, &eng_exp_plain).await;
    sqlx::query(
        "UPDATE audit_engagements
         SET access_ends_on = (now() AT TIME ZONE 'UTC')::date - 1
         WHERE workspace_id = $1 AND id = $2",
    )
    .bind(&workspace)
    .bind(&eng_exp_plain)
    .execute(&pool)
    .await
    .unwrap();

    // 5. Removed reviewer
    let eng_removed = create_eng("w1-7-rem", "Removed Eng", "chk-356-7-removed", &d_removed).await;
    restrict(&eng_removed).await;
    release_engagement(&app, &workspace, "operator", &operator, &eng_removed).await;
    let (status, rem_resp) = send_json(
        &app,
        Method::POST,
        &format!("/api/audit-engagements/{eng_removed}/reviewers/auditor/remove"),
        &operator,
        Some(json!({ "workspaceId": workspace, "memberId": "operator" })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{rem_resp}");

    // 6. Unreleased draft engagement (restricted) — must return 404 (NEVER leak via 403!)
    let eng_draft = create_eng("w1-7-draft", "Draft Eng", "chk-356-7-draft", &d_draft).await;
    restrict(&eng_draft).await;

    // 7. Overlapping engagements: one restricted + revoked, one open + unrestricted -> stays 200!
    let eng_ov_end = create_eng(
        "w1-7-ov-end",
        "Overlap Ended",
        "chk-356-7-overlap",
        &d_overlap,
    )
    .await;
    restrict(&eng_ov_end).await;
    release_engagement(&app, &workspace, "operator", &operator, &eng_ov_end).await;
    let eng_ov_open = create_eng(
        "w1-7-ov-open",
        "Overlap Open",
        "chk-356-7-overlap",
        &d_overlap,
    )
    .await;
    release_engagement(&app, &workspace, "operator", &operator, &eng_ov_open).await;
    let (status, _) = send_json(
        &app,
        Method::POST,
        &format!("/api/audit-engagements/{eng_ov_end}/revoke"),
        &operator,
        Some(json!({ "workspaceId": workspace, "memberId": "operator" })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // Layer 2 verification: orphaned review_grants were deleted on revoke/complete/remove while
    // standalone and overlapping-open grants survived.
    let remaining_grants: Vec<String> = sqlx::query_scalar(
        "SELECT check_id FROM review_grants
         WHERE workspace_id = $1 AND member_id = 'auditor'
         ORDER BY check_id",
    )
    .bind(&workspace)
    .fetch_all(&pool)
    .await
    .unwrap();
    assert!(!remaining_grants.contains(&"chk-356-7-revoked".to_owned()));
    assert!(!remaining_grants.contains(&"chk-356-7-completed".to_owned()));
    assert!(!remaining_grants.contains(&"chk-356-7-removed".to_owned()));
    assert!(remaining_grants.contains(&"chk-356-7-standalone".to_owned()));
    assert!(remaining_grants.contains(&"chk-356-7-overlap".to_owned()));

    // Direct check read, export, and review routes fail closed for every ended/removed engagement.
    for (id, expected_statuses) in [
        ("chk-356-7-revoked", vec![StatusCode::NOT_FOUND]),
        ("chk-356-7-completed", vec![StatusCode::NOT_FOUND]),
        ("chk-356-7-removed", vec![StatusCode::NOT_FOUND]),
        ("chk-356-7-expired-restr", vec![StatusCode::FORBIDDEN]),
        ("chk-356-7-expired-plain", vec![StatusCode::NOT_FOUND]),
        ("chk-356-7-draft", vec![StatusCode::NOT_FOUND]),
    ] {
        let (st_get, body_get) = send_json(
            &app,
            Method::GET,
            &format!("/api/checks/{id}"),
            &auditor,
            None,
        )
        .await;
        assert!(
            expected_statuses.contains(&st_get),
            "GET /api/checks/{id} returned {st_get} {body_get}, expected {expected_statuses:?}"
        );
        let (st_exp, body_exp) = send_json(
            &app,
            Method::POST,
            &format!("/api/checks/{id}/export"),
            &auditor,
            Some(json!({ "workspaceId": workspace })),
        )
        .await;
        assert!(
            expected_statuses.contains(&st_exp),
            "POST /api/checks/{id}/export returned {st_exp} {body_exp}, expected {expected_statuses:?}"
        );
        let (st_rev, body_rev) = send_json(
            &app,
            Method::GET,
            &format!("/api/checks/{id}/review"),
            &auditor,
            None,
        )
        .await;
        assert!(
            expected_statuses.contains(&st_rev),
            "GET /api/checks/{id}/review returned {st_rev} {body_rev}, expected {expected_statuses:?}"
        );
    }

    // Standalone and overlapping open unrestricted checks remain accessible (200 OK).
    for id in ["chk-356-7-standalone", "chk-356-7-overlap"] {
        let (st_get, body_get) = send_json(
            &app,
            Method::GET,
            &format!("/api/checks/{id}"),
            &auditor,
            None,
        )
        .await;
        assert_eq!(st_get, StatusCode::OK, "GET /api/checks/{id}: {body_get}");
    }

    // GET /api/check-summaries and GET /api/overview include ONLY standalone & overlap checks.
    let (status, summaries) =
        send_json(&app, Method::GET, "/api/check-summaries", &auditor, None).await;
    assert_eq!(status, StatusCode::OK, "{summaries}");
    let summary_ids: BTreeSet<&str> = summaries["checks"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|c| c["id"].as_str())
        .collect();
    assert_eq!(
        summary_ids,
        BTreeSet::from(["chk-356-7-overlap", "chk-356-7-standalone"]),
        "{summaries}"
    );

    let (status, overview_resp) =
        send_json(&app, Method::GET, "/api/overview", &auditor, None).await;
    assert_eq!(status, StatusCode::OK, "{overview_resp}");
    assert_eq!(overview_resp["total"], 2, "{overview_resp}");
    let recent_ids: BTreeSet<&str> = overview_resp["recentChecks"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|c| c["id"].as_str())
        .collect();
    assert_eq!(
        recent_ids,
        BTreeSet::from(["chk-356-7-overlap", "chk-356-7-standalone"]),
        "{overview_resp}"
    );
}
