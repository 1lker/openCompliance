use super::*;

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn ac6_legal_hold_capability_separation_of_duties_and_retention_override() {
    let pool = test_pool().await;
    let (_dir, store, app) = build_signed_app(pool.clone());
    let workspace = access::random_token().unwrap();

    let admin = sign_in_as(
        &pool,
        &app,
        &workspace,
        "admin-only",
        Role::Operator,
        &[Preset::Administrator],
    )
    .await;
    let manager = sign_in_as(
        &pool,
        &app,
        &workspace,
        "manager-only",
        Role::Operator,
        &[Preset::ComplianceManager],
    )
    .await;
    let owner = sign_in_as(
        &pool,
        &app,
        &workspace,
        "owner-only",
        Role::Operator,
        &[Preset::ControlOwner],
    )
    .await;
    let contributor = sign_in_as(
        &pool,
        &app,
        &workspace,
        "contrib-only",
        Role::Operator,
        &[Preset::Contributor],
    )
    .await;
    let reviewer = sign_in_as(&pool, &app, &workspace, "reviewer", Role::Reviewer, &[]).await;
    let tester = sign_in_as(&pool, &app, &workspace, "tester", Role::Tester, &[]).await;
    let participant = sign_in_as(
        &pool,
        &app,
        &workspace,
        "participant",
        Role::Participant,
        &[],
    )
    .await;

    // ComplianceManager uploads a document and configures 1-day retention.
    let doc_bytes = format!("%PDF-1.7 legal hold override test bytes {workspace}").into_bytes();
    let doc_id = upload_document(
        &app,
        &workspace,
        "manager-only",
        &manager,
        "doc-lh",
        "HoldSubject",
        "hold-subject.pdf",
        "application/pdf",
        &doc_bytes,
    )
    .await;
    let (status, _) = send_json(
        &app,
        Method::PUT,
        "/api/retention/rules/uploaded_documents",
        &manager,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "manager-only",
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

    // 1. ALL 6 non-LEGAL_HOLD roles/presets get 403 role_not_allowed on place_hold!
    for (label, member_id, cookie) in [
        ("ComplianceManager", "manager-only", &manager),
        ("ControlOwner", "owner-only", &owner),
        ("Contributor", "contrib-only", &contributor),
        ("Reviewer", "reviewer", &reviewer),
        ("Tester", "tester", &tester),
        ("Participant", "participant", &participant),
    ] {
        let (status, body) = send_json(
            &app,
            Method::POST,
            "/api/retention/legal-holds",
            cookie,
            Some(json!({
                "workspaceId": workspace,
                "memberId": member_id,
                "requestId": format!("denied-{member_id}"),
                "evidenceClass": "uploaded_documents",
                "recordId": format!("{doc_id}:v1"),
                "title": "Unauthorized hold",
                "reason": "Must be rejected by route_guard",
            })),
        )
        .await;
        assert_eq!(
            status,
            StatusCode::FORBIDDEN,
            "{label} must be refused place_hold: {body}"
        );
        assert_eq!(body["error"], "role_not_allowed", "{label}: {body}");
    }

    // 2. Administrator (has legal_hold:workspace) places the hold -> 201 Created.
    let (status, placed) = send_json(
        &app,
        Method::POST,
        "/api/retention/legal-holds",
        &admin,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "admin-only",
            "requestId": "hold-ac6-1",
            "evidenceClass": "uploaded_documents",
            "recordId": format!("{doc_id}:v1"),
            "title": "Regulatory Inquiry 2026-99",
            "reason": "Preserve evidence for external regulator",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{placed}");
    let hold_id = placed["hold"]["id"].as_str().unwrap().to_owned();

    // The document is named only to a member who may open it: administration alone may not.
    assert_eq!(placed["hold"]["documentTitle"], Value::Null, "{placed}");
    let (status, listed) = send_json(
        &app,
        Method::GET,
        "/api/retention/legal-holds",
        &manager,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{listed}");
    assert_eq!(listed["holds"][0]["documentTitle"], "HoldSubject");

    // 3. ALL 6 non-LEGAL_HOLD roles/presets get 403 role_not_allowed on release_hold!
    for (label, member_id, cookie) in [
        ("ComplianceManager", "manager-only", &manager),
        ("ControlOwner", "owner-only", &owner),
        ("Contributor", "contrib-only", &contributor),
        ("Reviewer", "reviewer", &reviewer),
        ("Tester", "tester", &tester),
        ("Participant", "participant", &participant),
    ] {
        let (status, body) = send_json(
            &app,
            Method::POST,
            &format!("/api/retention/legal-holds/{hold_id}/release"),
            cookie,
            Some(json!({
                "workspaceId": workspace,
                "memberId": member_id,
                "requestId": format!("ac6-unauth-{label}"),
                "reason": "Unauthorized release",
            })),
        )
        .await;
        assert_eq!(
            status,
            StatusCode::FORBIDDEN,
            "{label} must be refused release_hold: {body}"
        );
        assert_eq!(body["error"], "role_not_allowed", "{label}: {body}");
    }

    // 4. ComplianceManager runs retention -> hold overrides retention and skips deletion!
    let (status, run_held) = send_json(
        &app,
        Method::POST,
        "/api/retention/run",
        &manager,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "manager-only",
            "requestId": "ac6-run-held",
            "evidenceClass": "uploaded_documents",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{run_held}");
    assert_eq!(run_held["deletedCount"], 0);
    assert_eq!(run_held["heldCount"], 1);
    assert!(store.read(&sha256_hex_bytes(&doc_bytes)).await.is_ok());

    // DELETE /api/documents/{id}/versions/1 names the legal_hold in holders.
    let (status, del_refused) = send_json(
        &app,
        Method::DELETE,
        &format!("/api/documents/{doc_id}/versions/1"),
        &manager,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{del_refused}");
    assert_eq!(del_refused["error"], "document_version_held");
    assert!(
        del_refused["holders"]
            .as_array()
            .unwrap()
            .iter()
            .any(|h| h["kind"] == "legal_hold"),
        "expected legal_hold in VersionKept.holders: {del_refused}"
    );

    // 5. Administrator releases the hold with reason -> 200 OK (second release -> 409).
    let (status, released) = send_json(
        &app,
        Method::POST,
        &format!("/api/retention/legal-holds/{hold_id}/release"),
        &admin,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "admin-only",
            "requestId": "ac6-release-1",
            "reason": "Regulatory inquiry formally closed",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{released}");
    assert_eq!(
        released["hold"]["releaseReason"],
        "Regulatory inquiry formally closed"
    );

    let (status, re_release) = send_json(
        &app,
        Method::POST,
        &format!("/api/retention/legal-holds/{hold_id}/release"),
        &admin,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "admin-only",
            "requestId": "ac6-release-2",
            "reason": "Second release",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{re_release}");
    assert_eq!(re_release["error"], "legal_hold_already_released");

    // 6. Next retention run deletes the unblocked record to a digest tombstone!
    let (status, run_deleted) = send_json(
        &app,
        Method::POST,
        "/api/retention/run",
        &manager,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "manager-only",
            "requestId": "ac6-run-delete",
            "evidenceClass": "uploaded_documents",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{run_deleted}");
    assert_eq!(run_deleted["deletedCount"], 1);
    assert_eq!(
        run_deleted["tombstones"][0]["originalDigest"],
        sha256_prefixed_bytes(&doc_bytes)
    );
    assert!(store.read(&sha256_hex_bytes(&doc_bytes)).await.is_err());

    // A deleted version is no longer named, also on the released hold it was under.
    let (status, listed) = send_json(
        &app,
        Method::GET,
        "/api/retention/legal-holds?status=released",
        &manager,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{listed}");
    assert_eq!(listed["holds"][0]["id"], hold_id.as_str());
    assert_eq!(listed["holds"][0]["documentTitle"], Value::Null, "{listed}");
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn w2_356_8_and_9_holders_current_revision_submissions_indirect_engagements_and_tombstone_submit()
 {
    let pool = test_pool().await;
    let (_dir, store, app) = build_signed_app(pool.clone());
    let workspace = access::random_token().unwrap();
    let operator = sign_in_as(&pool, &app, &workspace, "operator", Role::Operator, &[]).await;
    let reviewer_op = sign_in_as(&pool, &app, &workspace, "rev-op", Role::Operator, &[]).await;
    let _auditor = sign_in_as(&pool, &app, &workspace, "auditor", Role::Reviewer, &[]).await;
    let _successor = sign_in_as(&pool, &app, &workspace, "successor", Role::Operator, &[]).await;

    let ctrl_id = create_control(
        &app,
        &workspace,
        "operator",
        &operator,
        "w2-8-ctrl",
        "CC8.1 Holder Semantics",
    )
    .await;

    // 1. Upload documents for submission states (pending, accepted, returned, rejected) & indirect links.
    let upload_doc = |req_id: &str, title: &str, name: &str| {
        let app = app.clone();
        let workspace = workspace.clone();
        let operator = operator.clone();
        let req_id = req_id.to_owned();
        let title = title.to_owned();
        let name = name.to_owned();
        async move {
            let bytes = format!("%PDF-1.7 {req_id} {workspace}").into_bytes();
            let id = upload_document(
                &app,
                &workspace,
                "operator",
                &operator,
                &req_id,
                &title,
                &name,
                "application/pdf",
                &bytes,
            )
            .await;
            (id, bytes)
        }
    };

    let (doc_pending, _) = upload_doc("w2-8-pending", "PendingSubDoc", "pending.pdf").await;
    let (doc_accepted, _) = upload_doc("w2-8-accepted", "AcceptedSubDoc", "accepted.pdf").await;
    let (doc_returned, bytes_returned) =
        upload_doc("w2-8-returned", "ReturnedSubDoc", "returned.pdf").await;
    let (doc_rejected, bytes_rejected) =
        upload_doc("w2-8-rejected", "RejectedSubDoc", "rejected.pdf").await;
    let (doc_change, bytes_change) = upload_doc("w2-8-change", "ChangeIndDoc", "change.pdf").await;
    let (doc_vendor, bytes_vendor) = upload_doc("w2-8-vendor", "VendorIndDoc", "vendor.pdf").await;
    let (doc_incident, bytes_incident) =
        upload_doc("w2-8-incident", "IncidentIndDoc", "incident.pdf").await;
    let (doc_nc, bytes_nc) = upload_doc("w2-8-nc", "NcIndDoc", "nc.pdf").await;

    // Create 4 evidence requests on rev 1 and submit each document.
    let submit_req = |key: &str, doc_id: &str| {
        let app = app.clone();
        let workspace = workspace.clone();
        let operator = operator.clone();
        let ctrl_id = ctrl_id.clone();
        let key = key.to_owned();
        let doc_id = doc_id.to_owned();
        async move {
            let (st, created) = send_json(
                &app,
                Method::POST,
                &format!("/api/controls/{ctrl_id}/evidence-requests"),
                &operator,
                Some(json!({
                    "workspaceId": workspace,
                    "memberId": "operator",
                    "requestId": format!("w2-8-req-{key}"),
                    "expectedRevision": 1,
                    "assigneeMemberId": "operator",
                    "prompt": format!("Provide {key} evidence"),
                    "dueOn": "2030-06-01",
                })),
            )
            .await;
            assert_eq!(st, StatusCode::CREATED, "{created}");
            let req_id = created["request"]["id"].as_str().unwrap().to_owned();

            let (st, sub) = send_json(
                &app,
                Method::POST,
                &format!("/api/controls/{ctrl_id}/evidence-requests/{req_id}/submit"),
                &operator,
                Some(json!({
                    "workspaceId": workspace,
                    "memberId": "operator",
                    "requestId": format!("w2-8-sub-{key}"),
                    "submission": {
                        "kind": "document",
                        "title": format!("Submitted {key}"),
                        "documentId": doc_id,
                        "version": 1,
                        "evidenceOn": "2026-01-10",
                    },
                })),
            )
            .await;
            assert_eq!(st, StatusCode::CREATED, "{sub}");
            req_id
        }
    };

    let _req_pending = submit_req("pending", &doc_pending).await;
    let req_accepted = submit_req("accepted", &doc_accepted).await;
    let req_returned = submit_req("returned", &doc_returned).await;
    let req_rejected = submit_req("rejected", &doc_rejected).await;
    // As after an API token's upload for a request that was reassigned: its creator submitted, another member is asked.
    sqlx::query(
        "UPDATE control_evidence_requests SET assignee_member_id = 'successor'
         WHERE workspace_id = $1 AND id = $2::bigint",
    )
    .bind(&workspace)
    .bind(&req_returned)
    .execute(&pool)
    .await
    .unwrap();

    for (req_id, kind, key) in [
        (&req_accepted, "accepted", "acc"),
        (&req_returned, "returned", "ret"),
        (&req_rejected, "rejected", "rej"),
    ] {
        let (st, rev) = send_json(
            &app,
            Method::POST,
            &format!("/api/controls/{ctrl_id}/evidence-requests/{req_id}/review"),
            &reviewer_op,
            Some(json!({
                "workspaceId": workspace,
                "memberId": "rev-op",
                "requestId": format!("w2-8-rev-{key}"),
                "attempt": 1,
                "review": { "kind": kind, "reason": format!("Marked {kind}") },
            })),
        )
        .await;
        assert_eq!(st, StatusCode::CREATED, "{rev}");
        // The submitter is told what is decided, the member the request asks what they have to change.
        let told: (String, String) = sqlx::query_as(
            "SELECT event_kind, recipient_scope::text FROM notification_events
             WHERE workspace_id = $1 AND target_kind = 'evidence_request' AND target_id = $2",
        )
        .bind(&workspace)
        .bind(req_id)
        .fetch_one(&pool)
        .await
        .unwrap();
        let expected = match kind {
            "returned" => ("returned_for_changes", "successor"),
            _ => ("approval_decided", "operator"),
        };
        assert_eq!(told.0, expected.0, "{kind}");
        assert!(told.1.contains(&format!("\"{}\"", expected.1)), "{told:?}");
    }

    // Seed indirect open engagement referencing change, vendor review, incident, nonconformity
    // (both effectiveness review doc and check_id), and applicability statement receipt link!
    insert_check_with_observation(
        &pool,
        &workspace,
        "chk-w2-8-nc",
        "2025-01-01T00:00:00Z",
        "Check referenced by nonconformity",
    )
    .await;
    insert_check_with_observation(
        &pool,
        &workspace,
        "chk-w2-8-soa",
        "2025-01-01T00:00:00Z",
        "Check referenced by applicability statement",
    )
    .await;
    let d_soa = fetch_check_revision_digest(&app, &operator, "chk-w2-8-soa").await;
    insert_check_with_observation(
        &pool,
        &workspace,
        "chk-w2-8-anchor",
        "2026-06-01T00:00:00Z",
        "Non-due anchor check for engagement",
    )
    .await;
    let d_anchor = fetch_check_revision_digest(&app, &operator, "chk-w2-8-anchor").await;
    let ctrl_id_num: i64 = ctrl_id.parse().unwrap();

    // Build the open engagement (anchored on non-due chk-w2-8-anchor).
    let (st, eng_resp) = send_json(
        &app,
        Method::POST,
        "/api/audit-engagements",
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "w2-8-eng",
            "title": "Indirect Holder Engagement",
            "periodFrom": "2025-01-01",
            "periodUntil": "2026-12-31",
            "accessStartsOn": "2026-01-01",
            "accessEndsOn": "2999-12-31",
            "reviewerMemberId": "auditor",
            "selections": [{
                "kind": "check",
                "checkId": "chk-w2-8-anchor",
                "evidenceRevisionDigest": d_anchor,
            }],
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{eng_resp}");
    let eng_id = eng_resp["id"].as_str().unwrap().to_owned();
    release_engagement(&app, &workspace, "operator", &operator, &eng_id).await;

    // 1) Change record + linked doc_change + audit_engagement_changes
    let change_id: i64 = sqlx::query_scalar(
        "INSERT INTO change_records
             (workspace_id, title, category, change_type, state, requester_member_id, request_id, request_digest)
         VALUES ($1, 'Deploy patch', 'cloud-console-and-iam', 'normal', 'draft', 'operator', 'w2-8-chg', $2)
         RETURNING id",
    )
    .bind(&workspace)
    .bind(vec![1u8; 32])
    .fetch_one(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO change_record_evidence_documents
             (workspace_id, change_id, document_id, document_version, linked_by_member_id)
         VALUES ($1, $2, $3, 1, 'operator')",
    )
    .bind(&workspace)
    .bind(change_id)
    .bind(doc_change.parse::<i64>().unwrap())
    .execute(&pool)
    .await
    .unwrap();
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

    // 2) Vendor + vendor review referencing doc_vendor + audit_engagement_vendors
    let (st, vendor_resp) = send_json(
        &app,
        Method::POST,
        "/api/vendors",
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "w2-8-vendor",
            "name": "Holder Vendor",
            "service": "Hosted service",
            "ownerMemberId": "operator",
            "dataShared": "personal",
            "processingRole": "processor",
            "country": "Ireland",
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{vendor_resp}");
    let vendor_id: i64 = vendor_resp["vendor"]["id"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();
    sqlx::query(
        "INSERT INTO vendor_reviews
             (workspace_id, vendor_id, vendor_revision, reviewed_on, reviewer_member_id,
              report_document_id, report_version, decision, decision_notes)
         VALUES ($1, $2, 1, '2026-01-10', 'operator', $3, 1, 'continue', 'Reviewed')",
    )
    .bind(&workspace)
    .bind(vendor_id)
    .bind(doc_vendor.parse::<i64>().unwrap())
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

    // 3) Incident + incident_documents referencing doc_incident + audit_engagement_incidents
    let (st, inc_resp) = send_json(
        &app,
        Method::POST,
        "/api/incidents",
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "w2-8-inc",
            "title": "Holder Incident",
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
    sqlx::query(
        "INSERT INTO incident_documents (workspace_id, incident_id, document_id)
         VALUES ($1, $2, $3)",
    )
    .bind(&workspace)
    .bind(inc_id)
    .bind(doc_incident.parse::<i64>().unwrap())
    .execute(&pool)
    .await
    .unwrap();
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

    // 4) Nonconformity linked to chk-w2-8-nc + effectiveness review linked to doc_nc + audit_engagement_nonconformities
    let nc_id: i64 = sqlx::query_scalar(
        "INSERT INTO nonconformities
             (workspace_id, source_kind, check_id, discovered_on, created_by_member_id, request_id, request_digest)
         VALUES ($1, 'failed_check', 'chk-w2-8-nc', '2026-01-12', 'operator', 'w2-8-nc', $2)
         RETURNING id",
    )
    .bind(&workspace)
    .bind(vec![3u8; 32])
    .fetch_one(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO nonconformity_revisions
             (workspace_id, nonconformity_id, revision, title, description, severity, owner_member_id,
              due_on, status, revised_by_member_id, request_id, request_digest)
         VALUES ($1, $2, 1, 'NC Title', 'NC Desc', 'high', 'operator', '2030-01-01', 'open',
                 'operator', 'w2-8-ncrev', $3)",
    )
    .bind(&workspace)
    .bind(nc_id)
    .bind(vec![4u8; 32])
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO nonconformity_effectiveness_reviews
             (workspace_id, nonconformity_id, nonconformity_revision, reviewed_owner_member_id,
              reviewer_member_id, reviewed_on, outcome, notes, evidence_document_id,
              evidence_document_version, request_id, request_digest)
         VALUES ($1, $2, 1, 'operator', 'rev-op', '2026-01-15', 'effective', 'Verified', $3, 1, 'w2-8-eff', $4)",
    )
    .bind(&workspace)
    .bind(nc_id)
    .bind(doc_nc.parse::<i64>().unwrap())
    .bind(vec![5u8; 32])
    .execute(&pool)
    .await
    .unwrap();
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

    // 5) Applicability statement + receipt link referencing chk-w2-8-soa + audit_engagement_applicability_statements
    sqlx::query(
        "INSERT INTO review_evidence_receipts (workspace_id, check_id, evidence_revision_digest, evidence)
         VALUES ($1, 'chk-w2-8-soa', $2, '{\"id\":\"chk-w2-8-soa\"}'::jsonb)
         ON CONFLICT DO NOTHING",
    )
    .bind(&workspace)
    .bind(&d_soa)
    .execute(&pool)
    .await
    .unwrap();
    let stmt_id: i64 = sqlx::query_scalar(
        "INSERT INTO program_applicability_statements
             (workspace_id, title, created_by_member_id, request_id)
         VALUES ($1, 'SoA 2026', 'operator', 'w2-8-soa')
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
    .bind(ctrl_id_num)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO applicability_statement_receipt_links
             (workspace_id, statement_id, control_id, link_id, check_id, evidence_revision_digest)
         VALUES ($1, $2, $3, 1, 'chk-w2-8-soa', $4)",
    )
    .bind(&workspace)
    .bind(stmt_id)
    .bind(ctrl_id_num)
    .bind(&d_soa)
    .execute(&pool)
    .await
    .unwrap();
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

    // Configure 1-day retention & backdate ALL documents and checks.
    for class in ["uploaded_documents", "connector_receipts"] {
        let (st, resp) = send_json(
            &app,
            Method::PUT,
            &format!("/api/retention/rules/{class}"),
            &operator,
            Some(json!({ "workspaceId": workspace, "memberId": "operator", "retentionDays": 1 })),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{resp}");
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

    // Verify DELETE /api/documents/{id}/versions/1 agrees on every indirect & submission holder!
    for held_doc in [
        &doc_pending,
        &doc_accepted,
        &doc_change,
        &doc_vendor,
        &doc_incident,
        &doc_nc,
    ] {
        let (st, del) = send_json(
            &app,
            Method::DELETE,
            &format!("/api/documents/{held_doc}/versions/1"),
            &operator,
            None,
        )
        .await;
        assert_eq!(st, StatusCode::CONFLICT, "{held_doc}: {del}");
        assert_eq!(del["error"], "document_version_held", "{held_doc}: {del}");
    }
    for unheld_doc in [&doc_returned, &doc_rejected] {
        let (st, del) = send_json(
            &app,
            Method::DELETE,
            &format!("/api/documents/{unheld_doc}/versions/1"),
            &operator,
            None,
        )
        .await;
        assert_eq!(st, StatusCode::CONFLICT, "{unheld_doc}: {del}");
        assert_eq!(
            del["error"], "document_version_retained",
            "returned/rejected submission must NOT hold {unheld_doc}: {del}"
        );
    }

    // Run retention #1: ONLY doc_returned and doc_rejected are deleted (2 deleted, 8 held: 6 docs + 2 checks)!
    let (st, run1) = send_json(
        &app,
        Method::POST,
        "/api/retention/run",
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "w2-8-run-1",
            "reason": "Delete returned/rejected submissions while holding active & indirect",
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{run1}");
    assert_eq!(run1["deletedCount"], 2, "{run1}");
    assert_eq!(run1["heldCount"], 8, "{run1}");
    assert!(
        store
            .read(&sha256_hex_bytes(&bytes_returned))
            .await
            .is_err()
    );
    assert!(
        store
            .read(&sha256_hex_bytes(&bytes_rejected))
            .await
            .is_err()
    );
    assert!(store.read(&sha256_hex_bytes(&bytes_change)).await.is_ok());
    assert!(store.read(&sha256_hex_bytes(&bytes_vendor)).await.is_ok());
    assert!(store.read(&sha256_hex_bytes(&bytes_incident)).await.is_ok());
    assert!(store.read(&sha256_hex_bytes(&bytes_nc)).await.is_ok());

    // 356-9: Submitting tombstoned doc_returned to a fresh evidence request MUST return 409 evidence_tombstoned!
    let (st, open_req) = send_json(
        &app,
        Method::POST,
        &format!("/api/controls/{ctrl_id}/evidence-requests"),
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "w2-9-req",
            "expectedRevision": 1,
            "assigneeMemberId": "operator",
            "prompt": "Try submitting tombstoned version",
            "dueOn": "2030-06-01",
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{open_req}");
    let open_req_id = open_req["request"]["id"].as_str().unwrap();
    let (st, tomb_sub) = send_json(
        &app,
        Method::POST,
        &format!("/api/controls/{ctrl_id}/evidence-requests/{open_req_id}/submit"),
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "w2-9-sub-tomb",
            "submission": {
                "kind": "document",
                "title": "Tombstoned file",
                "documentId": doc_returned,
                "version": 1,
                "evidenceOn": "2026-01-10",
            },
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CONFLICT, "{tomb_sub}");
    assert_eq!(tomb_sub["error"], "evidence_tombstoned", "{tomb_sub}");

    // Complete engagement & revise control to rev 2 -> ALL remaining 6 docs + 2 checks are deleted by real retention run!
    complete_engagement(&app, &workspace, "operator", &operator, &eng_id).await;
    revise_control(
        &app,
        &workspace,
        "operator",
        &operator,
        &ctrl_id,
        1,
        "w2-8-rev2",
        "CC8.1 Holder Semantics",
    )
    .await;
    let (st, run2) = send_json(
        &app,
        Method::POST,
        "/api/retention/run",
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "w2-8-run-2",
            "reason": "Release superseded revision and completed indirect engagement holders",
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{run2}");
    assert_eq!(run2["deletedCount"], 8, "{run2}");
    assert_eq!(run2["heldCount"], 0, "{run2}");
    for bytes in [&bytes_change, &bytes_vendor, &bytes_incident, &bytes_nc] {
        assert!(store.read(&sha256_hex_bytes(bytes)).await.is_err());
    }
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn indirect_engagement_writers_reject_tombstoned_records_and_lock_for_share() {
    let pool = test_pool().await;
    let (_dir, _store, app) = build_signed_app(pool.clone());
    let workspace = access::random_token().unwrap();
    let operator = sign_in_as(&pool, &app, &workspace, "operator", Role::Operator, &[]).await;
    let second_op = sign_in_as(&pool, &app, &workspace, "reviewer2", Role::Operator, &[]).await;

    // Seed a document and a check, plus a live document for control-pin candidate filtering.
    let doc_bytes = format!("%PDF-1.7 g2-indirect-tomb {workspace}").into_bytes();
    let tomb_doc = upload_document(
        &app,
        &workspace,
        "operator",
        &operator,
        "g2-ind-doc-tomb",
        "IndirectTombDoc",
        "ind-tomb.pdf",
        "application/pdf",
        &doc_bytes,
    )
    .await;
    let tomb_doc_id = tomb_doc.parse::<i64>().unwrap();
    let live_doc = upload_document(
        &app,
        &workspace,
        "operator",
        &operator,
        "g2-ind-doc-live",
        "IndirectLiveDoc",
        "ind-live.pdf",
        "application/pdf",
        PDF_SECOND,
    )
    .await;
    let live_doc_id = live_doc.parse::<i64>().unwrap();

    insert_check_with_observation(
        &pool,
        &workspace,
        "chk-g2-tomb",
        "2025-01-01T00:00:00Z",
        "Indirect check to be tombstoned",
    )
    .await;
    insert_check_with_observation(
        &pool,
        &workspace,
        "chk-g2-live",
        "2026-01-12T00:00:00Z",
        "Live check for engagement base",
    )
    .await;
    let live_check_digest = fetch_check_revision_digest(&app, &operator, "chk-g2-live").await;
    let tomb_check_digest = fetch_check_revision_digest(&app, &operator, "chk-g2-tomb").await;

    // Create a control, pin tomb_doc on rev 1, revise control to rev 2 so tomb_doc can be
    // tombstoned while leaving a historical pin row for candidates.rs to filter out.
    let ctrl_id = create_control(
        &app,
        &workspace,
        "operator",
        &operator,
        "g2-ind-ctrl",
        "CC8.1 Indirect Check",
    )
    .await;
    let _tomb_pin = pin_document(
        &app,
        &workspace,
        "operator",
        &operator,
        &ctrl_id,
        &tomb_doc,
        1,
        "g2-ind-pin-tomb",
    )
    .await;
    revise_control(
        &app,
        &workspace,
        "operator",
        &operator,
        &ctrl_id,
        1,
        "g2-ind-ctrl-rev2",
        "CC8.1 Indirect Check",
    )
    .await;

    // Create a vendor, a vendor review pointing to tomb_doc, a nonconformity linked to chk-g2-tomb,
    // and an applicability statement with a receipt link to chk-g2-tomb BEFORE tombstoning.
    let (st, vendor_resp) = send_json(
        &app,
        Method::POST,
        "/api/vendors",
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "g2-ind-vendor",
            "name": "Indirect Vendor",
            "service": "Hosted DB",
            "ownerMemberId": "operator",
            "dataShared": "personal",
            "processingRole": "processor",
            "country": "Ireland",
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{vendor_resp}");
    let vendor_id = vendor_resp["vendor"]["id"].as_str().unwrap().to_owned();
    sqlx::query(
        "INSERT INTO vendor_reviews
             (workspace_id, vendor_id, vendor_revision, reviewed_on, reviewer_member_id,
              report_document_id, report_version, decision, decision_notes)
         VALUES ($1, $2, 1, '2026-01-10', 'operator', $3, 1, 'continue', 'Reviewed')",
    )
    .bind(&workspace)
    .bind(vendor_id.parse::<i64>().unwrap())
    .bind(tomb_doc_id)
    .execute(&pool)
    .await
    .unwrap();

    let nc_id: i64 = sqlx::query_scalar(
        "INSERT INTO nonconformities
             (workspace_id, source_kind, check_id, discovered_on, created_by_member_id,
              request_id, request_digest)
         VALUES ($1, 'failed_check', 'chk-g2-tomb', '2026-01-12', 'operator', 'g2-ind-nc', $2)
         RETURNING id",
    )
    .bind(&workspace)
    .bind(vec![11u8; 32])
    .fetch_one(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO nonconformity_revisions
             (workspace_id, nonconformity_id, revision, title, description, severity,
              owner_member_id, due_on, status, corrective_action, revised_by_member_id,
              request_id, request_digest)
         VALUES ($1, $2, 1, 'Indirect NC', 'Desc', 'high', 'operator', '2030-01-01', 'open',
                 'Apply fix', 'operator', 'g2-ind-ncrev', $3)",
    )
    .bind(&workspace)
    .bind(nc_id)
    .bind(vec![12u8; 32])
    .execute(&pool)
    .await
    .unwrap();

    let stmt_id: i64 = sqlx::query_scalar(
        "INSERT INTO program_applicability_statements
             (workspace_id, title, created_by_member_id, request_id)
         VALUES ($1, 'Indirect SoA', 'operator', 'g2-ind-soa')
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
    .bind(ctrl_id.parse::<i64>().unwrap())
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO review_evidence_receipts (workspace_id, check_id, evidence_revision_digest, evidence)
         VALUES ($1, 'chk-g2-tomb', $2, '{\"id\":\"chk-g2-tomb\"}'::jsonb)
         ON CONFLICT DO NOTHING",
    )
    .bind(&workspace)
    .bind(&tomb_check_digest)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO applicability_statement_receipt_links
             (workspace_id, statement_id, control_id, link_id, check_id, evidence_revision_digest)
         VALUES ($1, $2, $3, 1, 'chk-g2-tomb', $4)",
    )
    .bind(&workspace)
    .bind(stmt_id)
    .bind(ctrl_id.parse::<i64>().unwrap())
    .bind(&tomb_check_digest)
    .execute(&pool)
    .await
    .unwrap();

    // Create a base open engagement (on live check) for incident pin tests.
    let (st, eng_resp) = send_json(
        &app,
        Method::POST,
        "/api/audit-engagements",
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "g2-ind-eng-base",
            "title": "Indirect Base Engagement",
            "periodFrom": "2026-01-01",
            "periodUntil": "2026-01-31",
            "accessStartsOn": "2026-01-01",
            "accessEndsOn": "2999-12-31",
            "selections": [{
                "kind": "check",
                "checkId": "chk-g2-live",
                "evidenceRevisionDigest": live_check_digest,
            }],
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{eng_resp}");
    let base_eng_id = eng_resp["id"].as_str().unwrap().to_owned();

    // Tombstone tomb_doc:v1 and chk-g2-tomb via retention.
    for class in ["uploaded_documents", "connector_receipts"] {
        let (st, _) = send_json(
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
        assert_eq!(st, StatusCode::OK);
    }
    sqlx::query(
        "UPDATE evidence_document_versions
         SET uploaded_at = '2025-01-01T00:00:00Z', retention_due_at = '2025-01-02T00:00:00Z'
         WHERE workspace_id = $1 AND document_id = $2",
    )
    .bind(&workspace)
    .bind(tomb_doc_id)
    .execute(&pool)
    .await
    .unwrap();
    let (st, run_tomb) = send_json(
        &app,
        Method::POST,
        "/api/retention/run",
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "g2-ind-tomb-run",
            "reason": "Tombstone indirect targets",
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{run_tomb}");
    assert_eq!(run_tomb["deletedCount"], 2, "{run_tomb}");

    // 1) GET /api/audit-engagements/evidence-candidates excludes tombstoned checks and doc versions.
    let (st, cands) = send_json(
        &app,
        Method::GET,
        "/api/audit-engagements/evidence-candidates",
        &operator,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{cands}");
    let cand_str = cands.to_string();
    assert!(cand_str.contains("chk-g2-live"), "{cands}");
    assert!(!cand_str.contains("chk-g2-tomb"), "{cands}");
    assert!(!cand_str.contains("IndirectTombDoc"), "{cands}");

    // 2) Indirect engagement attachments referencing tombstoned records return 409 evidence_tombstoned.
    for (req_id, extra) in [
        ("g2-ind-eng-vendor", json!({ "vendorIds": [vendor_id] })),
        (
            "g2-ind-eng-nc",
            json!({ "nonconformityIds": [nc_id.to_string()] }),
        ),
        (
            "g2-ind-eng-soa",
            json!({ "applicabilityStatementId": stmt_id.to_string() }),
        ),
    ] {
        let mut body = json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": req_id,
            "title": "Should Reject Tombstoned Indirect",
            "periodFrom": "2026-01-01",
            "periodUntil": "2026-01-31",
            "accessStartsOn": "2026-01-01",
            "accessEndsOn": "2999-12-31",
            "selections": [],
        });
        for (k, v) in extra.as_object().unwrap() {
            body[k] = v.clone();
        }
        let (st, resp) = send_json(
            &app,
            Method::POST,
            "/api/audit-engagements",
            &operator,
            Some(body),
        )
        .await;
        assert_eq!(st, StatusCode::CONFLICT, "{req_id}: {resp}");
        assert_eq!(resp["error"], "evidence_tombstoned", "{req_id}: {resp}");
    }

    // 3) Linking a tombstoned document version in incidents, vendor reviews, and nonconformity
    //    effectiveness reviews returns 409 evidence_tombstoned.
    let (st, inc_tomb_resp) = send_json(
        &app,
        Method::POST,
        "/api/incidents",
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "g2-ind-inc-tomb",
            "title": "Incident With Tombstoned Doc",
            "description": "Should reject tombstoned doc",
            "kind": "security",
            "severity": "medium",
            "detectedAt": "2026-01-10T00:00:00Z",
            "ownerMemberId": "operator",
            "linkedDocumentIds": [tomb_doc],
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CONFLICT, "{inc_tomb_resp}");
    assert_eq!(inc_tomb_resp["error"], "evidence_tombstoned");

    let (st, eff_tomb_resp) = send_json(
        &app,
        Method::POST,
        &format!("/api/nonconformities/{nc_id}/effectiveness-reviews"),
        &second_op,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "reviewer2",
            "requestId": "g2-ind-eff-tomb",
            "expectedRevision": 1,
            "reviewedOn": "2026-01-15",
            "outcome": "effective",
            "notes": "Attempt to attach tombstoned doc",
            "evidenceDocumentId": tomb_doc,
            "evidenceDocumentVersion": 1,
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CONFLICT, "{eff_tomb_resp}");
    assert_eq!(eff_tomb_resp["error"], "evidence_tombstoned");

    // 4) Deterministic FOR SHARE vs FOR UPDATE test on POST /api/incidents/{id}/engagements:
    //    create an incident linked to live_doc, hold FOR UPDATE on live_doc:v1 in Tx1, spawn
    //    pin_engagement, prove via pg_locks that pin_engagement waits on Tx1's lock, then
    //    tombstone live_doc:v1 in Tx1 and commit -> pin_engagement returns 409 evidence_tombstoned!
    let (st, inc_live_resp) = send_json(
        &app,
        Method::POST,
        "/api/incidents",
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "g2-ind-inc-live",
            "title": "Incident For Lock Race",
            "description": "Linked to live_doc",
            "kind": "security",
            "severity": "medium",
            "detectedAt": "2026-01-10T00:00:00Z",
            "ownerMemberId": "operator",
            "linkedDocumentIds": [live_doc],
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{inc_live_resp}");
    let inc_live_id = inc_live_resp["incident"]["id"].as_str().unwrap().to_owned();

    let mut tx_lock = pool.begin().await.unwrap();
    let holder_pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *tx_lock)
        .await
        .unwrap();
    sqlx::query(
        "SELECT 1 FROM evidence_document_versions
         WHERE workspace_id = $1 AND document_id = $2 AND version = 1
         FOR UPDATE",
    )
    .bind(&workspace)
    .bind(live_doc_id)
    .fetch_one(&mut *tx_lock)
    .await
    .unwrap();

    let pin_app = app.clone();
    let pin_cookie = operator.clone();
    let pin_ws = workspace.clone();
    let pin_eng = base_eng_id.clone();
    let pin_inc = inc_live_id.clone();
    let pin_task = tokio::spawn(async move {
        send_json(
            &pin_app,
            Method::POST,
            &format!("/api/incidents/{pin_inc}/engagements"),
            &pin_cookie,
            Some(json!({
                "workspaceId": pin_ws,
                "memberId": "operator",
                "requestId": "g2-ind-pin-race",
                "engagementId": pin_eng,
                "redactRestrictedFields": true,
            })),
        )
        .await
    });

    assert!(
        wait_for_pg_blocker(&pool, holder_pid, &pin_task).await,
        "pin_engagement must block on FOR SHARE while retention holds FOR UPDATE on linked document version"
    );

    sqlx::query(
        "UPDATE evidence_document_versions
         SET tombstoned_at = statement_timestamp()
         WHERE workspace_id = $1 AND document_id = $2 AND version = 1",
    )
    .bind(&workspace)
    .bind(live_doc_id)
    .execute(&mut *tx_lock)
    .await
    .unwrap();
    tx_lock.commit().await.unwrap();

    let (st, pin_race_resp) = pin_task.await.unwrap();
    assert_eq!(st, StatusCode::CONFLICT, "{pin_race_resp}");
    assert_eq!(pin_race_resp["error"], "evidence_tombstoned");
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn b75c_356_43_remediation_tasks_survive_tombstoning_and_open_tasks_hold_checks() {
    use crate::{
        connector_contract::{
            CheckResult, Collection, CollectionRun, Coverage, Observation, Outcome, Target,
            store as contract,
        },
        slack_connector::rules::ADMINS_TWO_FACTOR,
    };

    let pool = test_pool().await;
    let (_dir, store, app) = build_signed_app(pool.clone());
    let workspace = access::random_token().unwrap();
    let operator = sign_in_as(&pool, &app, &workspace, "operator", Role::Operator, &[]).await;

    let record_check = |target_id: &'static str, finished: &str, outcome: Outcome| {
        let pool = pool.clone();
        let workspace = workspace.clone();
        let finished = finished.parse::<DateTime<Utc>>().unwrap();
        async move {
            let result = CheckResult::new(
                Collection {
                    rule: ADMINS_TWO_FACTOR,
                    target: Target {
                        id: target_id.to_owned(),
                        name: format!("Workspace {target_id}"),
                    },
                    run: CollectionRun {
                        requested_scope: vec![target_id.to_owned()],
                        window_from: None,
                        as_of: finished,
                        collector_version: "test-collector@1",
                        started_at: finished,
                        finished_at: finished,
                    },
                    coverage: Coverage::complete(),
                },
                outcome,
                vec![Observation {
                    key: format!("{target_id}-{outcome:?}"),
                    label: "Observed setting".to_owned(),
                    detail: format!("Outcome: {}", outcome.as_str()),
                    source: target_id.to_owned(),
                    observed_at: finished,
                }],
                ADMINS_TWO_FACTOR.statement.to_owned(),
            );
            let mut tx = pool.begin().await.unwrap();
            let id = contract::record(&mut tx, &workspace, &result)
                .await
                .unwrap();
            tx.commit().await.unwrap();
            id
        }
    };

    let due_on = (Utc::now() + chrono::Duration::days(14))
        .format("%Y-%m-%d")
        .to_string();

    // Case A: failing check `fail_1` opens `t_fixed`, then passing check `pass_2` auto-closes it.
    // `fail_1` will be tombstoned while `pass_2` stays live.
    let fail_1 = record_check("T-CASE-A", "2025-01-01T10:00:00Z", Outcome::Failed).await;
    let (st, t_fixed_resp) = send_json(
        &app,
        Method::POST,
        "/api/remediations",
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "b75c-43-open-a",
            "sourceKind": "connector_check",
            "sourceId": fail_1,
            "ownerMemberId": "operator",
            "severity": "medium",
            "dueOn": due_on,
            "dueReason": "Fix within SLA",
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{t_fixed_resp}");
    let t_fixed_id = t_fixed_resp["id"].as_str().unwrap().to_owned();
    let pass_2 = record_check("T-CASE-A", "2025-01-02T10:00:00Z", Outcome::Passed).await;

    // Case B: failing check `fail_held` (under legal hold) opens `t_fixed_by_deleted_pass`, then
    // `pass_deleted` auto-closes it. `pass_deleted` will be tombstoned first while `fail_held` stays live.
    let fail_held = record_check("T-CASE-B", "2025-01-01T10:00:00Z", Outcome::Failed).await;
    let (st, t_pass_del_resp) = send_json(
        &app,
        Method::POST,
        "/api/remediations",
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "b75c-43-open-b",
            "sourceKind": "connector_check",
            "sourceId": fail_held,
            "ownerMemberId": "operator",
            "severity": "medium",
            "dueOn": due_on,
            "dueReason": "Fix within SLA",
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{t_pass_del_resp}");
    let t_pass_del_id = t_pass_del_resp["id"].as_str().unwrap().to_owned();
    let pass_deleted = record_check("T-CASE-B", "2025-01-02T10:00:00Z", Outcome::Passed).await;

    let (st, hold_resp) = send_json(
        &app,
        Method::POST,
        "/api/retention/legal-holds",
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "b75c-43-hold-fail-b",
            "evidenceClass": "connector_receipts",
            "recordId": fail_held,
            "title": "Hold Case B Failure",
            "reason": "Force proving pass to expire first",
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{hold_resp}");

    // Case C: unfixed failing check `fail_open` opens `t_open` with no passing check.
    let fail_open = record_check("T-CASE-C", "2025-01-01T10:00:00Z", Outcome::Failed).await;
    let (st, t_open_resp) = send_json(
        &app,
        Method::POST,
        "/api/remediations",
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "b75c-43-open-c",
            "sourceKind": "connector_check",
            "sourceId": fail_open,
            "ownerMemberId": "operator",
            "severity": "high",
            "dueOn": due_on,
            "dueReason": "Open issue must hold check",
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{t_open_resp}");
    let t_open_id = t_open_resp["id"].as_str().unwrap().to_owned();

    // Confirm both auto-closed tasks start with NULL proof_check_id & verified_at in Postgres.
    let pre_persisted: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM remediation_tasks
         WHERE workspace_id = $1 AND id = ANY($2)
           AND (proof_check_id IS NOT NULL OR verified_at IS NOT NULL)",
    )
    .bind(&workspace)
    .bind(vec![
        t_fixed_id.parse::<i64>().unwrap(),
        t_pass_del_id.parse::<i64>().unwrap(),
    ])
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(pre_persisted, 0);

    // Backdate due_on on all three tasks into the past so any open (or resurrected!) task shows
    // up in Needs attention (`overdueRemediations`) and My work (`overdue`).
    sqlx::query(
        "UPDATE remediation_tasks
         SET due_on = '2025-01-15'
         WHERE workspace_id = $1 AND id = ANY($2)",
    )
    .bind(&workspace)
    .bind(vec![
        t_fixed_id.parse::<i64>().unwrap(),
        t_pass_del_id.parse::<i64>().unwrap(),
        t_open_id.parse::<i64>().unwrap(),
    ])
    .execute(&pool)
    .await
    .unwrap();

    // Configure 1-day retention on connector_receipts and keep `pass_2` future-dated so ONLY
    // `fail_1`, `fail_held`, `pass_deleted`, and `fail_open` are due.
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
         SET retention_due_at = '2099-01-01T00:00:00Z'
         WHERE workspace_id = $1 AND id = $2",
    )
    .bind(&workspace)
    .bind(&pass_2)
    .execute(&pool)
    .await
    .unwrap();

    // Preview must show `fail_1` and `pass_deleted` eligible, and `fail_open` held by open_remediation.
    let (st, preview) = send_json(
        &app,
        Method::GET,
        "/api/retention/preview?evidenceClass=connector_receipts",
        &operator,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{preview}");
    let eligible_ids: Vec<&str> = preview["eligible"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|item| item["recordId"].as_str())
        .collect();
    assert!(
        eligible_ids.contains(&fail_1.as_str()) && eligible_ids.contains(&pass_deleted.as_str()),
        "expected fail_1 and pass_deleted eligible: {preview}"
    );
    let fail_open_held = preview["held"]
        .as_array()
        .unwrap()
        .iter()
        .find(|item| item["recordId"] == fail_open)
        .expect("fail_open must be held in retention preview");
    let open_blocker = fail_open_held["blockers"]
        .as_array()
        .unwrap()
        .iter()
        .find(|b| b["kind"] == "open_remediation")
        .expect("fail_open must carry an open_remediation blocker");
    assert_eq!(open_blocker["id"], t_open_id);
    assert_eq!(
        open_blocker["reason"],
        "Referenced by an open remediation task"
    );

    // Run through the scheduled retention job engine.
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
            due_soon: None,
        },
    )
    .await
    .unwrap();
    assert_eq!(outcome.deleted_count, 2);
    assert_eq!(outcome.held_count, 2);

    // Verify `connector_check_records` deleted for `fail_1` and `pass_deleted`, preserved for `fail_open`.
    let remaining_deleted_recs: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM connector_check_records
         WHERE workspace_id = $1 AND check_id = ANY($2)",
    )
    .bind(&workspace)
    .bind(vec![fail_1.clone(), pass_deleted.clone()])
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(remaining_deleted_recs, 0);

    // Verify persisted `(proof_check_id, verified_at)` with `verified_by IS NULL` on both fixed tasks.
    type PersistedTaskRow = (i64, Option<String>, Option<DateTime<Utc>>, Option<String>);
    let persisted_rows: Vec<PersistedTaskRow> = sqlx::query_as(
        "SELECT id, proof_check_id, verified_at, verified_by
         FROM remediation_tasks
         WHERE workspace_id = $1 AND id = ANY($2)
         ORDER BY id ASC",
    )
    .bind(&workspace)
    .bind(vec![
        t_fixed_id.parse::<i64>().unwrap(),
        t_pass_del_id.parse::<i64>().unwrap(),
    ])
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(persisted_rows.len(), 2);
    assert_eq!(persisted_rows[0].1.as_deref(), Some(pass_2.as_str()));
    assert!(persisted_rows[0].2.is_some());
    assert!(persisted_rows[0].3.is_none());
    assert_eq!(persisted_rows[1].1.as_deref(), Some(pass_deleted.as_str()));
    assert!(persisted_rows[1].2.is_some());
    assert!(persisted_rows[1].3.is_none());

    // 1. Needs attention: neither fixed task resurrected; `t_open` stays in overdueRemediations.
    let (st, needs_attention) = send_json(
        &app,
        Method::GET,
        "/api/workspace/readiness/needs-attention",
        &operator,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{needs_attention}");
    let overdue_rem_ids: Vec<&str> = needs_attention["groups"]["overdueRemediations"]["rows"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|item| item["id"].as_str())
        .collect();
    assert!(
        !overdue_rem_ids.contains(&t_fixed_id.as_str()),
        "{needs_attention}"
    );
    assert!(
        !overdue_rem_ids.contains(&t_pass_del_id.as_str()),
        "{needs_attention}"
    );
    assert!(
        overdue_rem_ids.contains(&t_open_id.as_str()),
        "{needs_attention}"
    );

    // 2. My work: neither fixed task resurrected; `t_open` stays open; and `fail_held` (already
    //    proven fixed by tombstoned `pass_deleted`) must NOT reappear as an unhandled `failed_check`.
    let (st, my_work) = send_json(&app, Method::GET, "/api/my-work", &operator, None).await;
    assert_eq!(st, StatusCode::OK, "{my_work}");
    let mut my_work_rem_ids = Vec::new();
    let mut my_work_failed_check_ids = Vec::new();
    for bucket in [
        "overdue", "dueToday", "dueSoon", "upcoming", "waiting", "noDate",
    ] {
        if let Some(items) = my_work["groups"][bucket]["items"].as_array() {
            for item in items {
                if item["kind"] == "remediation_task"
                    && let Some(id) = item["id"].as_str()
                {
                    my_work_rem_ids.push(id.to_owned());
                } else if item["kind"] == "failed_check"
                    && let Some(check_id) = item["checkId"].as_str()
                {
                    my_work_failed_check_ids.push(check_id.to_owned());
                }
            }
        }
    }
    assert!(!my_work_rem_ids.contains(&t_fixed_id), "{my_work}");
    assert!(!my_work_rem_ids.contains(&t_pass_del_id), "{my_work}");
    assert!(my_work_rem_ids.contains(&t_open_id), "{my_work}");
    assert!(
        !my_work_failed_check_ids.contains(&fail_held),
        "live failing check whose proving pass was tombstoned must not resurface as failed_check: {my_work}"
    );

    // 3. Remediation tasks list: fixed tasks remain `verified`/`run` with proofCheckId + verifiedAt;
    //    `t_open` remains `open` and its check is still readable (200 OK).
    let (st, rem_list) = send_json(&app, Method::GET, "/api/remediations", &operator, None).await;
    assert_eq!(st, StatusCode::OK, "{rem_list}");
    let tasks = rem_list["tasks"].as_array().unwrap();
    for (task_id, expected_proof) in [(&t_fixed_id, &pass_2), (&t_pass_del_id, &pass_deleted)] {
        let task = tasks
            .iter()
            .find(|t| t["id"] == task_id.as_str())
            .expect("fixed task must remain in /api/remediations");
        assert_eq!(task["status"], "verified", "{task}");
        assert_eq!(task["closedBy"], "run", "{task}");
        assert_eq!(task["proofCheckId"], expected_proof.as_str(), "{task}");
        assert!(task["verifiedAt"].is_string(), "{task}");
        assert_eq!(task["overdue"], false, "{task}");
    }
    let open_task = tasks
        .iter()
        .find(|t| t["id"] == t_open_id.as_str())
        .expect("open task must remain in /api/remediations");
    assert_eq!(open_task["status"], "open", "{open_task}");

    let (st, check_resp) = send_json(
        &app,
        Method::GET,
        &format!("/api/checks/{fail_open}"),
        &operator,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{check_resp}");

    // Opening a new remediation task on a tombstoned check is refused cleanly.
    let (st, tomb_open_resp) = send_json(
        &app,
        Method::POST,
        "/api/remediations",
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "b75c-43-open-tombstoned",
            "sourceKind": "connector_check",
            "sourceId": fail_1,
            "ownerMemberId": "operator",
            "severity": "medium",
            "dueOn": due_on,
            "dueReason": "Should fail on tombstoned check",
        })),
    )
    .await;
    assert_eq!(st, StatusCode::NOT_FOUND, "{tomb_open_resp}");

    // Opening a new remediation task on `fail_held` (live under hold, but already proven fixed by
    // the now-tombstoned `pass_deleted`) must also be refused with 409 remediation_not_eligible.
    let (st, settled_open_resp) = send_json(
        &app,
        Method::POST,
        "/api/remediations",
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "b75c-43-open-settled-held",
            "sourceKind": "connector_check",
            "sourceId": fail_held,
            "ownerMemberId": "operator",
            "severity": "medium",
            "dueOn": due_on,
            "dueReason": "Already fixed by tombstoned pass_deleted",
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CONFLICT, "{settled_open_resp}");
    assert_eq!(
        settled_open_resp["error"], "remediation_not_eligible",
        "{settled_open_resp}"
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL"]
async fn people_joins_import_pruning_respects_legal_holds_and_latest_id_order() {
    let pool = test_pool().await;
    let (_dir, _store, app) = build_signed_app(pool.clone());
    let workspace = access::random_token().unwrap();
    let operator = sign_in_as(&pool, &app, &workspace, "operator", Role::Operator, &[]).await;

    let upload_screening = |csv: &str| {
        let app = app.clone();
        let operator = operator.clone();
        let csv = csv.to_owned();
        async move {
            let (st, body) = send_json(
                &app,
                Method::POST,
                "/api/people-joins/screening-imports",
                &operator,
                Some(json!({
                    "sourceKind": "screening_csv",
                    "sourceName": "Checkr CSV",
                    "csv": csv,
                })),
            )
            .await;
            assert_eq!(st, StatusCode::CREATED, "{body}");
            body["import"]["id"]
                .as_str()
                .unwrap()
                .parse::<i64>()
                .unwrap()
        }
    };

    // 1. Uploading a 2nd screening import prunes the unheld 1st import.
    let scr_1 = upload_screening(
        "work_email,record_id,status,outcome_category,completed_on\nalice@northwind.example,chk-1,completed,clear,2026-03-01\n",
    )
    .await;
    let scr_2 = upload_screening(
        "work_email,record_id,status,outcome_category,completed_on\nalice@northwind.example,chk-2,completed,clear,2026-03-02\n",
    )
    .await;
    assert!(scr_2 > scr_1);
    let scr_ids: Vec<i64> = sqlx::query_scalar(
        "SELECT id FROM people_joins_screening_imports WHERE workspace_id = $1 ORDER BY id ASC",
    )
    .bind(&workspace)
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(
        scr_ids,
        vec![scr_2],
        "unheld superseded screening import must be pruned"
    );

    // 2. Placing a record-specific legal hold on scr_2 preserves scr_2 across subsequent uploads.
    let (st, rec_hold) = send_json(
        &app,
        Method::POST,
        "/api/retention/legal-holds",
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "prune-hold-scr-2",
            "evidenceClass": "people_records",
            "recordId": format!("people_joins_screening_import:{scr_2}"),
            "title": "Preserve screening import #2",
            "reason": "Litigation hold",
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{rec_hold}");
    let rec_hold_id = rec_hold["hold"]["id"].as_str().unwrap().to_owned();

    let scr_3 = upload_screening(
        "work_email,record_id,status,outcome_category,completed_on\nalice@northwind.example,chk-3,completed,clear,2026-03-03\n",
    )
    .await;
    let scr_ids: Vec<i64> = sqlx::query_scalar(
        "SELECT id FROM people_joins_screening_imports WHERE workspace_id = $1 ORDER BY id ASC",
    )
    .bind(&workspace)
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(
        scr_ids,
        vec![scr_2, scr_3],
        "legally held superseded screening import must not be pruned"
    );

    // 3. Even if scr_3 has an earlier imported_at timestamp (backwards clock step), ORDER BY id DESC
    //    LIMIT 1 still selects scr_3 as the latest import (412-35).
    sqlx::query(
        "UPDATE people_joins_screening_imports
         SET imported_at = imported_at - interval '1 hour'
         WHERE workspace_id = $1 AND id = $2",
    )
    .bind(&workspace)
    .bind(scr_3)
    .execute(&pool)
    .await
    .unwrap();
    let (st, status) = send_json(&app, Method::GET, "/api/people-joins", &operator, None).await;
    assert_eq!(st, StatusCode::OK, "{status}");
    assert_eq!(
        status["latestScreeningImport"]["id"],
        scr_3.to_string(),
        "latest screening import must follow ORDER BY id DESC LIMIT 1: {status}"
    );

    // 4. Uploading scr_4 prunes unheld scr_3 while continuing to preserve held scr_2.
    let scr_4 = upload_screening(
        "work_email,record_id,status,outcome_category,completed_on\nalice@northwind.example,chk-4,completed,clear,2026-03-04\n",
    )
    .await;
    let scr_ids: Vec<i64> = sqlx::query_scalar(
        "SELECT id FROM people_joins_screening_imports WHERE workspace_id = $1 ORDER BY id ASC",
    )
    .bind(&workspace)
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(
        scr_ids,
        vec![scr_2, scr_4],
        "unheld scr_3 must be pruned while held scr_2 remains"
    );

    // 5. Release record hold and place a class-wide people_records legal hold: all existing rows
    //    must survive a new upload, and once released a subsequent upload prunes them all.
    let (st, _) = send_json(
        &app,
        Method::POST,
        &format!("/api/retention/legal-holds/{rec_hold_id}/release"),
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "prune-hold-scr-2-rel",
            "reason": "Replaced by class hold",
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    let (st, class_hold) = send_json(
        &app,
        Method::POST,
        "/api/retention/legal-holds",
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "prune-class-hold",
            "evidenceClass": "people_records",
            "title": "Class-wide people records hold",
            "reason": "Preserve all people records",
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{class_hold}");
    let class_hold_id = class_hold["hold"]["id"].as_str().unwrap().to_owned();

    let scr_5 = upload_screening(
        "work_email,record_id,status,outcome_category,completed_on\nalice@northwind.example,chk-5,completed,clear,2026-03-05\n",
    )
    .await;
    let scr_ids: Vec<i64> = sqlx::query_scalar(
        "SELECT id FROM people_joins_screening_imports WHERE workspace_id = $1 ORDER BY id ASC",
    )
    .bind(&workspace)
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(
        scr_ids,
        vec![scr_2, scr_4, scr_5],
        "class-wide people_records hold must prevent pruning all superseded screening imports"
    );

    let (st, _) = send_json(
        &app,
        Method::POST,
        &format!("/api/retention/legal-holds/{class_hold_id}/release"),
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "prune-class-hold-rel",
            "reason": "Hold lifted",
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    let scr_6 = upload_screening(
        "work_email,record_id,status,outcome_category,completed_on\nalice@northwind.example,chk-6,completed,clear,2026-03-06\n",
    )
    .await;
    let scr_ids: Vec<i64> = sqlx::query_scalar(
        "SELECT id FROM people_joins_screening_imports WHERE workspace_id = $1 ORDER BY id ASC",
    )
    .bind(&workspace)
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(
        scr_ids,
        vec![scr_6],
        "all unheld superseded screening imports must be pruned once holds are released"
    );

    // 6. Repeat pruning + legal-hold preservation + ORDER BY id DESC verification for training imports.
    let upload_training = |csv: &str| {
        let app = app.clone();
        let operator = operator.clone();
        let csv = csv.to_owned();
        async move {
            let (st, body) = send_json(
                &app,
                Method::POST,
                "/api/people-joins/training-imports",
                &operator,
                Some(json!({
                    "sourceKind": "knowbe4_csv",
                    "sourceName": "KnowBe4 CSV",
                    "csv": csv,
                })),
            )
            .await;
            assert_eq!(st, StatusCode::CREATED, "{body}");
            body["import"]["id"]
                .as_str()
                .unwrap()
                .parse::<i64>()
                .unwrap()
        }
    };

    let trn_1 = upload_training(
        "work_email,enrollment_id,campaign_name,status,completed_on\nalice@northwind.example,enr-1,Security Onboarding,Completed,2026-03-01\n",
    )
    .await;
    let trn_2 = upload_training(
        "work_email,enrollment_id,campaign_name,status,completed_on\nalice@northwind.example,enr-2,Security Onboarding,Completed,2026-03-02\n",
    )
    .await;
    assert!(trn_2 > trn_1);
    let trn_ids: Vec<i64> = sqlx::query_scalar(
        "SELECT id FROM people_joins_training_imports WHERE workspace_id = $1 ORDER BY id ASC",
    )
    .bind(&workspace)
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(
        trn_ids,
        vec![trn_2],
        "unheld superseded training import must be pruned"
    );

    let (st, trn_hold) = send_json(
        &app,
        Method::POST,
        "/api/retention/legal-holds",
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "prune-hold-trn-2",
            "evidenceClass": "people_records",
            "recordId": format!("people_joins_training_import:{trn_2}"),
            "title": "Preserve training import #2",
            "reason": "Regulatory review",
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{trn_hold}");

    let trn_3 = upload_training(
        "work_email,enrollment_id,campaign_name,status,completed_on\nalice@northwind.example,enr-3,Security Onboarding,Completed,2026-03-03\n",
    )
    .await;
    let trn_ids: Vec<i64> = sqlx::query_scalar(
        "SELECT id FROM people_joins_training_imports WHERE workspace_id = $1 ORDER BY id ASC",
    )
    .bind(&workspace)
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(
        trn_ids,
        vec![trn_2, trn_3],
        "legally held superseded training import must not be pruned"
    );

    sqlx::query(
        "UPDATE people_joins_training_imports
         SET imported_at = imported_at - interval '1 hour'
         WHERE workspace_id = $1 AND id = $2",
    )
    .bind(&workspace)
    .bind(trn_3)
    .execute(&pool)
    .await
    .unwrap();
    let (st, status) = send_json(&app, Method::GET, "/api/people-joins", &operator, None).await;
    assert_eq!(st, StatusCode::OK, "{status}");
    assert_eq!(
        status["latestTrainingImport"]["id"],
        trn_3.to_string(),
        "latest training import must follow ORDER BY id DESC LIMIT 1: {status}"
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn check_detail_carries_retention_holders_only_for_members_who_read_retention() {
    let pool = test_pool().await;
    let (_dir, _store, app) = build_signed_app(pool.clone());
    let workspace = access::random_token().unwrap();

    let admin = sign_in_as(
        &pool,
        &app,
        &workspace,
        "admin-only",
        Role::Operator,
        &[Preset::Administrator],
    )
    .await;
    let manager = sign_in_as(
        &pool,
        &app,
        &workspace,
        "manager-only",
        Role::Operator,
        &[Preset::ComplianceManager],
    )
    .await;
    let owner = sign_in_as(
        &pool,
        &app,
        &workspace,
        "owner-only",
        Role::Operator,
        &[Preset::ControlOwner],
    )
    .await;
    insert_check_with_observation(
        &pool,
        &workspace,
        "chk-held",
        "2026-01-10T00:00:00Z",
        "alice opened the pull request",
    )
    .await;

    let (status, detail) =
        send_json(&app, Method::GET, "/api/checks/chk-held", &manager, None).await;
    assert_eq!(status, StatusCode::OK, "{detail}");
    assert_eq!(detail["blockers"], json!([]), "{detail}");

    let (status, placed) = send_json(
        &app,
        Method::POST,
        "/api/retention/legal-holds",
        &admin,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "admin-only",
            "requestId": "hold-check-detail",
            "evidenceClass": "connector_receipts",
            "recordId": "chk-held",
            "title": "Regulatory inquiry",
            "reason": "Preserve evidence for the regulator",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{placed}");

    let (status, detail) =
        send_json(&app, Method::GET, "/api/checks/chk-held", &manager, None).await;
    assert_eq!(status, StatusCode::OK, "{detail}");
    let blockers = detail["blockers"]
        .as_array()
        .expect("blockers for a compliance manager");
    assert_eq!(blockers.len(), 1, "{detail}");
    assert_eq!(blockers[0]["kind"], "legal_hold", "{detail}");
    assert_eq!(blockers[0]["label"], "Regulatory inquiry", "{detail}");

    let (status, detail) = send_json(&app, Method::GET, "/api/checks/chk-held", &owner, None).await;
    assert_eq!(status, StatusCode::OK, "{detail}");
    assert!(
        detail.get("blockers").is_none(),
        "a control owner cannot read record retention status, so the field is absent: {detail}"
    );
}
