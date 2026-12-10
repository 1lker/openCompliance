use super::*;

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn pinned_engagement_snapshots_and_handoff_stay_frozen_after_post_pin_writes() {
    let pool = pool().await;
    let app = signed_app(&pool);
    let workspace = access::random_token().unwrap();
    let op_a = sign_in_as(&pool, &app, &workspace, "op-a", Role::Operator, &[]).await;
    let op_b = sign_in_as(&pool, &app, &workspace, "op-b", Role::Operator, &[]).await;
    let reviewer = sign_in_as(&pool, &app, &workspace, "rev-a", Role::Reviewer, &[]).await;
    let today = today(&pool).await;

    // Seed an internal audit, a management review with 1 open action (A1), and a nonconformity.
    let (status, created_ia) = post(
        &app,
        "/api/internal-audits",
        &op_a,
        json!({
            "workspaceId": workspace,
            "memberId": "op-a",
            "requestId": "freeze-ia-1",
            "title": "Frozen Snapshot Internal Audit",
            "scope": "Access reviews and deployment controls",
            "criteria": "ISO/IEC 27001:2022 clause 9.2",
            "plannedDate": today,
            "auditorName": "Nadia Okafor",
            "independenceNote": "Independent external auditor."
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{created_ia}");
    let ia_id = created_ia["audit"]["id"].as_str().unwrap().to_owned();

    let (status, created_mr) = post(
        &app,
        "/api/management-reviews",
        &op_a,
        json!({
            "workspaceId": workspace,
            "memberId": "op-a",
            "requestId": "freeze-mr-1",
            "title": "Frozen Snapshot Management Review",
            "reviewDate": today,
            "attendees": [{ "memberId": "op-a", "name": "Op A", "roleTitle": "ISMS Manager" }],
            "inputs": complete_inputs_json()
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{created_mr}");
    let mr_id = created_mr["review"]["id"].as_str().unwrap().to_owned();

    let (status, mr_with_a1) = post(
        &app,
        &format!("/api/management-reviews/{mr_id}/actions"),
        &op_a,
        json!({
            "workspaceId": workspace,
            "memberId": "op-a",
            "requestId": "freeze-mr-a1",
            "title": "Pre-pin follow-up action A1",
            "ownerMemberId": "op-a",
            "dueOn": days_ahead(today, 30)
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{mr_with_a1}");
    let a1_id = mr_with_a1["review"]["actions"][0]["id"]
        .as_str()
        .unwrap()
        .to_owned();

    let (status, created_nc) = post(
        &app,
        "/api/nonconformities",
        &op_a,
        json!({
            "workspaceId": workspace,
            "memberId": "op-a",
            "requestId": "freeze-nc-1",
            "sourceKind": "incident",
            "title": "Frozen Snapshot Nonconformity",
            "description": "Gap discovered prior to engagement pinning.",
            "correctiveAction": "Enforce automated review guard.",
            "severity": "high",
            "ownerMemberId": "op-a"
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{created_nc}");
    let nc_id = created_nc["nonconformity"]["id"]
        .as_str()
        .unwrap()
        .to_owned();

    // Pin all three records to an open engagement with an active external reviewer.
    let (status, eng) = post(
        &app,
        "/api/audit-engagements",
        &op_a,
        json!({
            "workspaceId": workspace,
            "memberId": "op-a",
            "requestId": "freeze-eng-1",
            "title": "Frozen Snapshot Verification Audit",
            "reviewerMemberId": "rev-a",
            "periodFrom": days_ago(today, 10),
            "periodUntil": days_ahead(today, 1),
            "accessStartsOn": today,
            "accessEndsOn": days_ahead(today, 14),
            "selections": [],
            "internalAuditIds": [&ia_id],
            "managementReviewIds": [&mr_id],
            "nonconformityIds": [&nc_id]
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{eng}");
    let eng_id = eng["id"].as_str().unwrap().to_owned();

    let (status, _) = post(
        &app,
        &format!("/api/audit-engagements/{eng_id}/release"),
        &op_a,
        json!({ "workspaceId": workspace, "memberId": "op-a" }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // Export the signed handoff package before post-pin writes and capture pinned revisions.
    let (status, handoff_before) = post(
        &app,
        &format!("/api/audit-engagements/{eng_id}/export"),
        &reviewer,
        json!({ "workspaceId": workspace, "memberId": "rev-a" }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{handoff_before}");
    let pinned_ia_rev = handoff_before["internalAudits"][0]["revision"]
        .as_i64()
        .unwrap();
    let pinned_mr_rev = handoff_before["managementReviews"][0]["revision"]
        .as_i64()
        .unwrap();
    let pinned_nc_rev = handoff_before["nonconformities"][0]["revision"]
        .as_i64()
        .unwrap();
    assert_eq!(handoff_before["internalAudits"][0]["findings"], json!([]));
    assert_eq!(
        handoff_before["managementReviews"][0]["actions"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    assert_eq!(
        handoff_before["managementReviews"][0]["actions"][0]["id"],
        a1_id
    );
    assert_eq!(
        handoff_before["managementReviews"][0]["actions"][0]["status"],
        "open"
    );
    assert_eq!(
        handoff_before["nonconformities"][0]["effectivenessReviews"],
        json!([])
    );

    // Post-pin write (a): record a new finding on IA.
    let (status, ia_after_finding) = post(
        &app,
        &format!("/api/internal-audits/{ia_id}/findings"),
        &op_a,
        json!({
            "workspaceId": workspace,
            "memberId": "op-a",
            "requestId": "freeze-ia-post-pin-finding",
            "grade": "minor_nonconformity",
            "title": "Post-pin finding",
            "description": "Must never leak into the pinned snapshot."
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{ia_after_finding}");
    assert_eq!(
        ia_after_finding["audit"]["findings"]
            .as_array()
            .unwrap()
            .len(),
        1
    );

    // Post-pin write (b): add second action A2 on MR and complete pre-pin action A1.
    let (status, mr_with_a2) = post(
        &app,
        &format!("/api/management-reviews/{mr_id}/actions"),
        &op_a,
        json!({
            "workspaceId": workspace,
            "memberId": "op-a",
            "requestId": "freeze-mr-a2",
            "title": "Post-pin follow-up action A2",
            "ownerMemberId": "op-b",
            "dueOn": days_ahead(today, 45)
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{mr_with_a2}");

    let (status, mr_after_complete) = post(
        &app,
        &format!("/api/management-reviews/{mr_id}/actions/{a1_id}/complete"),
        &op_a,
        json!({ "workspaceId": workspace, "memberId": "op-a" }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{mr_after_complete}");
    assert_eq!(
        mr_after_complete["review"]["actions"]
            .as_array()
            .unwrap()
            .len(),
        2
    );

    // Post-pin write (c): record a not_effective effectiveness review on NC by operator B.
    let (status, nc_after_review) = post(
        &app,
        &format!("/api/nonconformities/{nc_id}/effectiveness-reviews"),
        &op_b,
        json!({
            "workspaceId": workspace,
            "memberId": "op-b",
            "requestId": "freeze-nc-post-pin-eff",
            "reviewedOn": today,
            "outcome": "not_effective",
            "notes": "Post-pin verification failed; must stay hidden from pinned snapshot."
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{nc_after_review}");
    assert_eq!(
        nc_after_review["nonconformity"]["effectivenessReviews"]
            .as_array()
            .unwrap()
            .len(),
        1
    );

    // Re-read engagement as operator and reviewer, standalone reviewer reads, and re-export handoff.
    let (status, op_eng) = get(&app, &format!("/api/audit-engagements/{eng_id}"), &op_a).await;
    assert_eq!(status, StatusCode::OK, "{op_eng}");
    let (status, rev_eng) = get(&app, &format!("/api/audit-engagements/{eng_id}"), &reviewer).await;
    assert_eq!(status, StatusCode::OK, "{rev_eng}");

    let (status, rev_ia) = get(&app, &format!("/api/internal-audits/{ia_id}"), &reviewer).await;
    assert_eq!(status, StatusCode::OK, "{rev_ia}");
    let (status, rev_mr) = get(&app, &format!("/api/management-reviews/{mr_id}"), &reviewer).await;
    assert_eq!(status, StatusCode::OK, "{rev_mr}");
    let (status, rev_nc) = get(&app, &format!("/api/nonconformities/{nc_id}"), &reviewer).await;
    assert_eq!(status, StatusCode::OK, "{rev_nc}");

    let (status, rev_ia_list) = get(&app, "/api/internal-audits", &reviewer).await;
    assert_eq!(status, StatusCode::OK, "{rev_ia_list}");
    let (status, rev_mr_list) = get(&app, "/api/management-reviews", &reviewer).await;
    assert_eq!(status, StatusCode::OK, "{rev_mr_list}");
    let (status, rev_mr_revs) = get(
        &app,
        &format!("/api/management-reviews/{mr_id}/revisions"),
        &reviewer,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{rev_mr_revs}");
    let (status, rev_nc_list) = get(&app, "/api/nonconformities", &reviewer).await;
    assert_eq!(status, StatusCode::OK, "{rev_nc_list}");

    let (status, handoff_after) = post(
        &app,
        &format!("/api/audit-engagements/{eng_id}/export"),
        &reviewer,
        json!({ "workspaceId": workspace, "memberId": "rev-a" }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{handoff_after}");

    // Assert pinned IA still has 0 findings everywhere.
    for ia_snap in [
        &op_eng["internalAudits"][0],
        &rev_eng["internalAudits"][0],
        &handoff_after["internalAudits"][0],
        &rev_ia["audit"],
    ] {
        assert_eq!(ia_snap["id"], ia_id, "{ia_snap}");
        assert_eq!(ia_snap["revision"], pinned_ia_rev, "{ia_snap}");
        assert_eq!(ia_snap["findings"], json!([]), "{ia_snap}");
    }
    assert_eq!(rev_ia_list["audits"][0]["id"], ia_id, "{rev_ia_list}");
    assert_eq!(
        rev_ia_list["audits"][0]["findingsCount"], 0,
        "{rev_ia_list}"
    );

    // Assert pinned MR still has only A1 in open state (not A2, not completed) and frozen counts.
    for mr_snap in [
        &op_eng["managementReviews"][0],
        &rev_eng["managementReviews"][0],
        &handoff_after["managementReviews"][0],
        &rev_mr["review"],
    ] {
        assert_eq!(mr_snap["id"], mr_id, "{mr_snap}");
        assert_eq!(mr_snap["revision"], pinned_mr_rev, "{mr_snap}");
        let actions = mr_snap["actions"].as_array().unwrap();
        assert_eq!(actions.len(), 1, "{mr_snap}");
        assert_eq!(actions[0]["id"], a1_id, "{mr_snap}");
        assert_eq!(actions[0]["status"], "open", "{mr_snap}");
        assert!(actions[0]["completedBy"].is_null(), "{mr_snap}");
        assert!(actions[0]["completedAt"].is_null(), "{mr_snap}");
        if let Some(count) = mr_snap.get("actionsCount").and_then(Value::as_i64) {
            assert_eq!(count, 1, "{mr_snap}");
        }
        if let Some(open_count) = mr_snap.get("openActionsCount").and_then(Value::as_i64) {
            assert_eq!(open_count, 1, "{mr_snap}");
        }
    }
    assert_eq!(rev_mr_list["reviews"][0]["id"], mr_id, "{rev_mr_list}");
    assert_eq!(
        rev_mr_list["reviews"][0]["actionsCount"], 1,
        "{rev_mr_list}"
    );
    assert_eq!(
        rev_mr_list["reviews"][0]["openActionsCount"], 1,
        "{rev_mr_list}"
    );
    assert_eq!(
        rev_mr_revs["revisions"][0]["revision"], pinned_mr_rev,
        "{rev_mr_revs}"
    );
    assert_eq!(
        rev_mr_revs["revisions"][0]["actionsCount"], 1,
        "{rev_mr_revs}"
    );
    assert_eq!(
        rev_mr_revs["revisions"][0]["openActionsCount"], 1,
        "{rev_mr_revs}"
    );

    // Assert pinned NC still has 0 effectiveness reviews everywhere.
    for nc_snap in [
        &op_eng["nonconformities"][0],
        &rev_eng["nonconformities"][0],
        &handoff_after["nonconformities"][0],
        &rev_nc["nonconformity"],
    ] {
        assert_eq!(nc_snap["id"], nc_id, "{nc_snap}");
        assert_eq!(nc_snap["revision"], pinned_nc_rev, "{nc_snap}");
        assert_eq!(nc_snap["effectivenessReviews"], json!([]), "{nc_snap}");
    }
    assert_eq!(
        rev_nc_list["nonconformities"][0]["id"], nc_id,
        "{rev_nc_list}"
    );
    assert_eq!(
        rev_nc_list["nonconformities"][0]["effectivenessReviewsCount"], 0,
        "{rev_nc_list}"
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn detail_read_supports_pinned_revision_and_engagement_scope_across_multiple_engagements() {
    let pool = pool().await;
    let app = signed_app(&pool);
    let workspace = access::random_token().unwrap();
    let op = sign_in_as(&pool, &app, &workspace, "op", Role::Operator, &[]).await;
    let reviewer = sign_in_as(&pool, &app, &workspace, "rev", Role::Reviewer, &[]).await;
    let owner = sign_in_as(
        &pool,
        &app,
        &workspace,
        "owner",
        Role::Operator,
        &[Preset::ControlOwner],
    )
    .await;
    let today = today(&pool).await;

    // Create rev 1 of an internal audit, a management review, and a nonconformity owned by `owner`.
    let (status, ia) = post(
        &app,
        "/api/internal-audits",
        &op,
        json!({
            "workspaceId": workspace,
            "memberId": "op",
            "requestId": "pin-read-ia-1",
            "title": "Audit Rev 1",
            "scope": "Initial scope",
            "criteria": "ISO 27001",
            "plannedDate": today,
            "auditorName": "Nadia Okafor",
            "independenceNote": "Independent."
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{ia}");
    let ia_id = ia["audit"]["id"].as_str().unwrap().to_owned();

    let (status, mr) = post(
        &app,
        "/api/management-reviews",
        &op,
        json!({
            "workspaceId": workspace,
            "memberId": "op",
            "requestId": "pin-read-mr-1",
            "title": "Review Rev 1",
            "reviewDate": today,
            "attendees": [{ "memberId": "op", "name": "Op", "roleTitle": "ISMS Manager" }],
            "inputs": complete_inputs_json()
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{mr}");
    let mr_id = mr["review"]["id"].as_str().unwrap().to_owned();

    let (status, nc) = post(
        &app,
        "/api/nonconformities",
        &op,
        json!({
            "workspaceId": workspace,
            "memberId": "op",
            "requestId": "pin-read-nc-1",
            "sourceKind": "incident",
            "title": "NC Rev 1",
            "description": "Initial NC description.",
            "severity": "medium",
            "ownerMemberId": "owner",
            "discoveredOn": today
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{nc}");
    let nc_id = nc["nonconformity"]["id"].as_str().unwrap().to_owned();

    // Engagement A pins rev 1 of all three records and is released to `rev`.
    let (status, eng_a) = post(
        &app,
        "/api/audit-engagements",
        &op,
        json!({
            "workspaceId": workspace,
            "memberId": "op",
            "requestId": "pin-read-eng-a",
            "title": "Engagement A",
            "reviewerMemberId": "rev",
            "periodFrom": days_ago(today, 10),
            "periodUntil": days_ahead(today, 1),
            "accessStartsOn": today,
            "accessEndsOn": days_ahead(today, 14),
            "selections": [],
            "internalAuditIds": [&ia_id],
            "managementReviewIds": [&mr_id],
            "nonconformityIds": [&nc_id]
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{eng_a}");
    let eng_a_id = eng_a["id"].as_str().unwrap().to_owned();
    let (status, _) = post(
        &app,
        &format!("/api/audit-engagements/{eng_a_id}/release"),
        &op,
        json!({ "workspaceId": workspace, "memberId": "op" }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // Advance all three records after Engagement A pinned rev 1.
    let (status, _) = post(
        &app,
        &format!("/api/internal-audits/{ia_id}/revisions"),
        &op,
        json!({
            "expectedRevision": 1,
            "workspaceId": workspace,
            "memberId": "op",
            "requestId": "pin-read-ia-rev2",
            "title": "Audit Rev 2",
            "scope": "Expanded scope",
            "criteria": "ISO 27001",
            "plannedDate": today,
            "status": "in_progress",
            "auditorName": "Nadia Okafor",
            "independenceNote": "Independent."
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let (status, _) = post(
        &app,
        &format!("/api/internal-audits/{ia_id}/findings"),
        &op,
        json!({
            "workspaceId": workspace,
            "memberId": "op",
            "requestId": "pin-read-ia-f1",
            "grade": "observation",
            "title": "Post-EngA finding",
            "description": "Added after Engagement A pinned rev 1."
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);

    let (status, _) = post(
        &app,
        &format!("/api/management-reviews/{mr_id}/revisions"),
        &op,
        json!({
            "expectedRevision": 1,
            "workspaceId": workspace,
            "memberId": "op",
            "requestId": "pin-read-mr-rev2",
            "title": "Review Rev 2",
            "reviewDate": today,
            "attendees": [{ "memberId": "op", "name": "Op", "roleTitle": "ISMS Manager" }],
            "inputs": complete_inputs_json()
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let (status, _) = post(
        &app,
        &format!("/api/management-reviews/{mr_id}/actions"),
        &op,
        json!({
            "workspaceId": workspace,
            "memberId": "op",
            "requestId": "pin-read-mr-a1",
            "title": "Post-EngA action",
            "ownerMemberId": "op",
            "dueOn": days_ahead(today, 30)
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);

    let (status, _) = post(
        &app,
        &format!("/api/nonconformities/{nc_id}/revisions"),
        &op,
        json!({
            "expectedRevision": 1,
            "workspaceId": workspace,
            "memberId": "op",
            "requestId": "pin-read-nc-rev2",
            "title": "NC Rev 2",
            "description": "Updated NC description.",
            "ownerMemberId": "owner",
            "dueOn": days_ahead(today, 90),
            "status": "action_completed"
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);

    // Engagement B pins the newer revisions (IA rev 3, MR rev 3, NC rev 2) for the same reviewer.
    let (status, eng_b) = post(
        &app,
        "/api/audit-engagements",
        &op,
        json!({
            "workspaceId": workspace,
            "memberId": "op",
            "requestId": "pin-read-eng-b",
            "title": "Engagement B",
            "reviewerMemberId": "rev",
            "periodFrom": days_ago(today, 10),
            "periodUntil": days_ahead(today, 1),
            "accessStartsOn": today,
            "accessEndsOn": days_ahead(today, 14),
            "selections": [],
            "internalAuditIds": [&ia_id],
            "managementReviewIds": [&mr_id],
            "nonconformityIds": [&nc_id]
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{eng_b}");
    let eng_b_id = eng_b["id"].as_str().unwrap().to_owned();
    let (status, _) = post(
        &app,
        &format!("/api/audit-engagements/{eng_b_id}/release"),
        &op,
        json!({ "workspaceId": workspace, "memberId": "op" }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // Both operator and multi-engagement reviewer read Engagement A's pinned rev 1 cleanly.
    for cookie in [&op, &reviewer] {
        let (status, ia_pinned) = get(
            &app,
            &format!("/api/internal-audits/{ia_id}?revision=1&engagementId={eng_a_id}"),
            cookie,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{ia_pinned}");
        assert_eq!(ia_pinned["audit"]["revision"], 1);
        assert_eq!(ia_pinned["audit"]["title"], "Audit Rev 1");
        assert_eq!(ia_pinned["audit"]["findings"], json!([]));

        let (status, mr_pinned) = get(
            &app,
            &format!("/api/management-reviews/{mr_id}?revision=1&engagementId={eng_a_id}"),
            cookie,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{mr_pinned}");
        assert_eq!(mr_pinned["review"]["revision"], 1);
        assert_eq!(mr_pinned["review"]["title"], "Review Rev 1");
        assert_eq!(mr_pinned["review"]["actions"], json!([]));

        let (status, nc_pinned) = get(
            &app,
            &format!("/api/nonconformities/{nc_id}?revision=1&engagementId={eng_a_id}"),
            cookie,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{nc_pinned}");
        assert_eq!(nc_pinned["nonconformity"]["revision"], 1);
        assert_eq!(nc_pinned["nonconformity"]["title"], "NC Rev 1");

        // Mismatched revision against Engagement A's pin returns 404.
        let (status, _) = get(
            &app,
            &format!("/api/internal-audits/{ia_id}?revision=2&engagementId={eng_a_id}"),
            cookie,
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND);
    }

    // Reviewer read event for engagementId=eng_a was recorded only against eng_a, not eng_b.
    let eng_a_reads: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM access_events
         WHERE workspace_id = $1 AND member_id = 'rev'
           AND kind = 'audit_internal_audit_read' AND audit_engagement_id = $2",
    )
    .bind(&workspace)
    .bind(&eng_a_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    let eng_b_reads: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM access_events
         WHERE workspace_id = $1 AND member_id = 'rev'
           AND kind = 'audit_internal_audit_read' AND audit_engagement_id = $2",
    )
    .bind(&workspace)
    .bind(&eng_b_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(eng_a_reads, 1);
    assert_eq!(eng_b_reads, 0);

    // Without engagementId, reviewer defaults to max pinned (rev 3) and rejects rev > max_pinned.
    let (status, rev_default) =
        get(&app, &format!("/api/internal-audits/{ia_id}"), &reviewer).await;
    assert_eq!(status, StatusCode::OK, "{rev_default}");
    assert_eq!(rev_default["audit"]["revision"], 3);
    assert_eq!(
        rev_default["audit"]["findings"].as_array().unwrap().len(),
        1
    );
    let (status, _) = get(
        &app,
        &format!("/api/internal-audits/{ia_id}?revision=4"),
        &reviewer,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, _) = get(
        &app,
        &format!("/api/internal-audits/{ia_id}?revision=0"),
        &reviewer,
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // AssignedOwner can read historical revision 1 of their own NC, but engagementId returns 404.
    let (status, owner_rev1) = get(
        &app,
        &format!("/api/nonconformities/{nc_id}?revision=1"),
        &owner,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{owner_rev1}");
    assert_eq!(owner_rev1["nonconformity"]["revision"], 1);
    assert_eq!(owner_rev1["nonconformity"]["title"], "NC Rev 1");
    let (status, _) = get(
        &app,
        &format!("/api/nonconformities/{nc_id}?engagementId={eng_a_id}"),
        &owner,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, _) = get(
        &app,
        &format!("/api/nonconformities?engagementId={eng_a_id}"),
        &owner,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, _) = get(
        &app,
        &format!("/api/nonconformities?auditEngagementId={eng_a_id}"),
        &owner,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn pinned_revision_history_is_scoped_and_redacted_per_engagement_and_role() {
    let pool = pool().await;
    let app = signed_app(&pool);
    let workspace = access::random_token().unwrap();
    let op = sign_in_as(&pool, &app, &workspace, "op", Role::Operator, &[]).await;
    let reviewer = sign_in_as(&pool, &app, &workspace, "rev", Role::Reviewer, &[]).await;
    let owner = sign_in_as(
        &pool,
        &app,
        &workspace,
        "owner",
        Role::Operator,
        &[Preset::ControlOwner],
    )
    .await;
    let other_owner = sign_in_as(
        &pool,
        &app,
        &workspace,
        "other-owner",
        Role::Operator,
        &[Preset::Contributor],
    )
    .await;
    let participant = sign_in_as(&pool, &app, &workspace, "part", Role::Participant, &[]).await;
    let today = today(&pool).await;

    // Create rev 1 of IA-1, IA-2 (unselected in Eng A, selected in Eng B), MR-1, and NC-1 (linked to IA-2).
    let (status, ia) = post(
        &app,
        "/api/internal-audits",
        &op,
        json!({
            "workspaceId": workspace,
            "memberId": "op",
            "requestId": "hist-pin-ia-1",
            "title": "History Audit Rev 1",
            "scope": "Initial scope",
            "criteria": "ISO 27001",
            "plannedDate": today,
            "auditorName": "Nadia Okafor",
            "independenceNote": "Independent."
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{ia}");
    let ia_id = ia["audit"]["id"].as_str().unwrap().to_owned();

    let (status, ia_src) = post(
        &app,
        "/api/internal-audits",
        &op,
        json!({
            "workspaceId": workspace,
            "memberId": "op",
            "requestId": "hist-pin-ia-src",
            "title": "Source Audit Only In Eng B",
            "scope": "Secondary scope",
            "criteria": "ISO 27001",
            "plannedDate": today,
            "auditorName": "Nadia Okafor",
            "independenceNote": "Independent."
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{ia_src}");
    let ia_src_id = ia_src["audit"]["id"].as_str().unwrap().to_owned();

    let (status, mr) = post(
        &app,
        "/api/management-reviews",
        &op,
        json!({
            "workspaceId": workspace,
            "memberId": "op",
            "requestId": "hist-pin-mr-1",
            "title": "History Review Rev 1",
            "reviewDate": today,
            "attendees": [{ "memberId": "op", "name": "Op", "roleTitle": "ISMS Manager" }],
            "inputs": complete_inputs_json()
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{mr}");
    let mr_id = mr["review"]["id"].as_str().unwrap().to_owned();

    let (status, nc) = post(
        &app,
        "/api/nonconformities",
        &op,
        json!({
            "workspaceId": workspace,
            "memberId": "op",
            "requestId": "hist-pin-nc-1",
            "sourceKind": "internal_audit",
            "internalAuditId": ia_src_id,
            "title": "History NC Rev 1",
            "description": "Initial NC linked to IA-2.",
            "severity": "medium",
            "ownerMemberId": "owner",
            "discoveredOn": today,
            "dueReason": "Aligned with quarterly access review"
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{nc}");
    let nc_id = nc["nonconformity"]["id"].as_str().unwrap().to_owned();

    // Engagement A pins rev 1 of IA-1, MR-1, and NC-1 (NOT IA-2).
    let (status, eng_a) = post(
        &app,
        "/api/audit-engagements",
        &op,
        json!({
            "workspaceId": workspace,
            "memberId": "op",
            "requestId": "hist-pin-eng-a",
            "title": "History Engagement A",
            "reviewerMemberId": "rev",
            "periodFrom": days_ago(today, 10),
            "periodUntil": days_ahead(today, 1),
            "accessStartsOn": today,
            "accessEndsOn": days_ahead(today, 14),
            "selections": [],
            "internalAuditIds": [&ia_id],
            "managementReviewIds": [&mr_id],
            "nonconformityIds": [&nc_id]
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{eng_a}");
    let eng_a_id = eng_a["id"].as_str().unwrap().to_owned();
    let (status, _) = post(
        &app,
        &format!("/api/audit-engagements/{eng_a_id}/release"),
        &op,
        json!({ "workspaceId": workspace, "memberId": "op" }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // Advance IA-1 to rev 3, MR-1 to rev 3, and NC-1 to rev 2 after Engagement A pinned rev 1.
    let (status, _) = post(
        &app,
        &format!("/api/internal-audits/{ia_id}/revisions"),
        &op,
        json!({
            "expectedRevision": 1,
            "workspaceId": workspace,
            "memberId": "op",
            "requestId": "hist-pin-ia-rev2",
            "title": "History Audit Rev 2",
            "scope": "Expanded scope",
            "criteria": "ISO 27001",
            "plannedDate": today,
            "status": "in_progress",
            "auditorName": "Nadia Okafor",
            "independenceNote": "Independent."
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let (status, _) = post(
        &app,
        &format!("/api/internal-audits/{ia_id}/findings"),
        &op,
        json!({
            "workspaceId": workspace,
            "memberId": "op",
            "requestId": "hist-pin-ia-f1",
            "grade": "observation",
            "title": "Post-EngA finding",
            "description": "Added after Engagement A pinned rev 1."
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);

    let (status, _) = post(
        &app,
        &format!("/api/management-reviews/{mr_id}/revisions"),
        &op,
        json!({
            "expectedRevision": 1,
            "workspaceId": workspace,
            "memberId": "op",
            "requestId": "hist-pin-mr-rev2",
            "title": "History Review Rev 2",
            "reviewDate": today,
            "attendees": [{ "memberId": "op", "name": "Op", "roleTitle": "ISMS Manager" }],
            "inputs": complete_inputs_json()
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let (status, _) = post(
        &app,
        &format!("/api/management-reviews/{mr_id}/actions"),
        &op,
        json!({
            "workspaceId": workspace,
            "memberId": "op",
            "requestId": "hist-pin-mr-a1",
            "title": "Post-EngA action",
            "ownerMemberId": "op",
            "dueOn": days_ahead(today, 30)
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);

    // Assigned owner saves an edit while preserving the existing dueReason even though dueOn == defaultDueOn.
    let (status, nc_rev2) = post(
        &app,
        &format!("/api/nonconformities/{nc_id}/revisions"),
        &owner,
        json!({
            "expectedRevision": 1,
            "workspaceId": workspace,
            "memberId": "owner",
            "requestId": "hist-pin-nc-rev2",
            "title": "History NC Rev 2",
            "description": "Updated by assigned owner.",
            "ownerMemberId": "owner",
            "dueOn": days_ahead(today, 90),
            "dueReason": "Aligned with quarterly access review",
            "status": "action_completed"
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{nc_rev2}");

    // Engagement B pins the newer revisions AND selects IA-2 for the same reviewer.
    let (status, eng_b) = post(
        &app,
        "/api/audit-engagements",
        &op,
        json!({
            "workspaceId": workspace,
            "memberId": "op",
            "requestId": "hist-pin-eng-b",
            "title": "History Engagement B",
            "reviewerMemberId": "rev",
            "periodFrom": days_ago(today, 10),
            "periodUntil": days_ahead(today, 1),
            "accessStartsOn": today,
            "accessEndsOn": days_ahead(today, 14),
            "selections": [],
            "internalAuditIds": [&ia_id, &ia_src_id],
            "managementReviewIds": [&mr_id],
            "nonconformityIds": [&nc_id]
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{eng_b}");
    let eng_b_id = eng_b["id"].as_str().unwrap().to_owned();
    let (status, _) = post(
        &app,
        &format!("/api/audit-engagements/{eng_b_id}/release"),
        &op,
        json!({ "workspaceId": workspace, "memberId": "op" }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // Engagement C is completed (closed) so reviewer reads scoped to it must return 404.
    let (status, eng_c) = post(
        &app,
        "/api/audit-engagements",
        &op,
        json!({
            "workspaceId": workspace,
            "memberId": "op",
            "requestId": "hist-pin-eng-c",
            "title": "Closed Engagement C",
            "reviewerMemberId": "rev",
            "periodFrom": days_ago(today, 10),
            "periodUntil": days_ahead(today, 1),
            "accessStartsOn": today,
            "accessEndsOn": days_ahead(today, 14),
            "selections": [],
            "internalAuditIds": [&ia_id],
            "managementReviewIds": [&mr_id],
            "nonconformityIds": [&nc_id]
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{eng_c}");
    let eng_c_id = eng_c["id"].as_str().unwrap().to_owned();
    let (status, _) = post(
        &app,
        &format!("/api/audit-engagements/{eng_c_id}/release"),
        &op,
        json!({ "workspaceId": workspace, "memberId": "op" }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, _) = post(
        &app,
        &format!("/api/audit-engagements/{eng_c_id}/complete"),
        &op,
        json!({ "workspaceId": workspace, "memberId": "op" }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // Engagement D is open for `rev` but pins only IA-2 (not IA-1, MR-1, or NC-1).
    let (status, eng_d) = post(
        &app,
        "/api/audit-engagements",
        &op,
        json!({
            "workspaceId": workspace,
            "memberId": "op",
            "requestId": "hist-pin-eng-d",
            "title": "Unselected Engagement D",
            "reviewerMemberId": "rev",
            "periodFrom": days_ago(today, 10),
            "periodUntil": days_ahead(today, 1),
            "accessStartsOn": today,
            "accessEndsOn": days_ahead(today, 14),
            "selections": [],
            "internalAuditIds": [&ia_src_id]
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{eng_d}");
    let eng_d_id = eng_d["id"].as_str().unwrap().to_owned();
    let (status, _) = post(
        &app,
        &format!("/api/audit-engagements/{eng_d_id}/release"),
        &op,
        json!({ "workspaceId": workspace, "memberId": "op" }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // Both operator and multi-engagement reviewer see ONLY revision 1 on Engagement A's pinned history,
    // and NC summary sources are redacted to Engagement A (hiding IA-2 even though reviewer sees IA-2 in Eng B).
    for (label, cookie) in [("operator", &op), ("reviewer", &reviewer)] {
        for suffix in [
            format!("?revision=1&engagementId={eng_a_id}"),
            format!("?engagementId={eng_a_id}"),
        ] {
            let (status, ia_hist) = get(
                &app,
                &format!("/api/internal-audits/{ia_id}/revisions{suffix}"),
                cookie,
            )
            .await;
            assert_eq!(status, StatusCode::OK, "{label} ia {suffix}: {ia_hist}");
            let ia_revs: Vec<i64> = ia_hist["revisions"]
                .as_array()
                .unwrap()
                .iter()
                .map(|r| r["revision"].as_i64().unwrap())
                .collect();
            assert_eq!(ia_revs, vec![1], "{label} ia {suffix}: {ia_hist}");
            if label == "reviewer" {
                assert_no_active_key(&ia_hist, "reviewer pinned IA revisions");
            }

            let (status, mr_hist) = get(
                &app,
                &format!("/api/management-reviews/{mr_id}/revisions{suffix}"),
                cookie,
            )
            .await;
            assert_eq!(status, StatusCode::OK, "{label} mr {suffix}: {mr_hist}");
            let mr_revs: Vec<i64> = mr_hist["revisions"]
                .as_array()
                .unwrap()
                .iter()
                .map(|r| r["revision"].as_i64().unwrap())
                .collect();
            assert_eq!(mr_revs, vec![1], "{label} mr {suffix}: {mr_hist}");
            if label == "reviewer" {
                assert_no_active_key(&mr_hist, "reviewer pinned MR revisions");
            }

            let (status, nc_hist) = get(
                &app,
                &format!("/api/nonconformities/{nc_id}/revisions{suffix}"),
                cookie,
            )
            .await;
            assert_eq!(status, StatusCode::OK, "{label} nc {suffix}: {nc_hist}");
            let nc_revs: Vec<i64> = nc_hist["revisions"]
                .as_array()
                .unwrap()
                .iter()
                .map(|r| r["revision"].as_i64().unwrap())
                .collect();
            assert_eq!(nc_revs, vec![1], "{label} nc {suffix}: {nc_hist}");
            assert!(
                nc_hist["revisions"][0]["internalAuditId"].is_null(),
                "{label} nc {suffix} must redact unselected IA-2 in Engagement A: {nc_hist}"
            );
            if label == "reviewer" {
                assert_no_active_key(&nc_hist, "reviewer pinned NC revisions");
            }
        }

        // Engagement B exposes both revisions AND preserves IA-2 source because Engagement B selects IA-2.
        let (status, nc_b_hist) = get(
            &app,
            &format!("/api/nonconformities/{nc_id}/revisions?revision=2&engagementId={eng_b_id}"),
            cookie,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{label} nc eng_b: {nc_b_hist}");
        let nc_b_revs: Vec<i64> = nc_b_hist["revisions"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| r["revision"].as_i64().unwrap())
            .collect();
        assert_eq!(nc_b_revs, vec![2, 1]);
        assert_eq!(
            nc_b_hist["revisions"][0]["internalAuditId"].as_str(),
            Some(ia_src_id.as_str())
        );

        // Mismatched revision against Engagement A's pin, unselected engagement, and out-of-range revision return 404.
        for path in [
            format!("/api/internal-audits/{ia_id}/revisions?revision=2&engagementId={eng_a_id}"),
            format!("/api/management-reviews/{mr_id}/revisions?revision=2&engagementId={eng_a_id}"),
            format!("/api/nonconformities/{nc_id}/revisions?revision=2&engagementId={eng_a_id}"),
            format!("/api/internal-audits/{ia_id}/revisions?engagementId={eng_d_id}"),
            format!("/api/management-reviews/{mr_id}/revisions?engagementId={eng_d_id}"),
            format!("/api/nonconformities/{nc_id}/revisions?engagementId={eng_d_id}"),
            format!("/api/internal-audits/{ia_id}/revisions?revision=99"),
            format!("/api/management-reviews/{mr_id}/revisions?revision=99"),
            format!("/api/nonconformities/{nc_id}/revisions?revision=99"),
        ] {
            let (status, body) = get(&app, &path, cookie).await;
            assert_eq!(status, StatusCode::NOT_FOUND, "{label} {path}: {body}");
        }

        // Invalid revision or engagementId returns 400.
        let (status, _) = get(
            &app,
            &format!("/api/internal-audits/{ia_id}/revisions?revision=0"),
            cookie,
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);

        // Revision cap without engagementId caps history to revision <= 1.
        let (status, capped_ia) = get(
            &app,
            &format!("/api/internal-audits/{ia_id}/revisions?revision=1"),
            cookie,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{label} capped IA: {capped_ia}");
        assert_eq!(capped_ia["revisions"].as_array().unwrap().len(), 1);
        assert_eq!(capped_ia["revisions"][0]["revision"], 1);
    }

    // Closed engagement returns 404 to reviewer across all three revision endpoints.
    for path in [
        format!("/api/internal-audits/{ia_id}/revisions?engagementId={eng_c_id}"),
        format!("/api/management-reviews/{mr_id}/revisions?engagementId={eng_c_id}"),
        format!("/api/nonconformities/{nc_id}/revisions?engagementId={eng_c_id}"),
    ] {
        let (status, body) = get(&app, &path, &reviewer).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "closed {path}: {body}");
    }

    // AssignedOwner can cap their own NC history by revision, gets 404 for engagementId or nonexistent revision,
    // and non-owner gets 404.
    let (status, owner_hist) = get(
        &app,
        &format!("/api/nonconformities/{nc_id}/revisions?revision=1"),
        &owner,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{owner_hist}");
    assert_eq!(owner_hist["revisions"].as_array().unwrap().len(), 1);
    assert_eq!(owner_hist["revisions"][0]["revision"], 1);
    for (cookie, path) in [
        (
            &owner,
            format!("/api/nonconformities/{nc_id}/revisions?engagementId={eng_a_id}"),
        ),
        (
            &owner,
            format!("/api/nonconformities/{nc_id}/revisions?revision=99"),
        ),
        (
            &other_owner,
            format!("/api/nonconformities/{nc_id}/revisions?revision=1"),
        ),
    ] {
        let (status, body) = get(&app, &path, cookie).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{path}: {body}");
    }

    // Participant receives 403 role_not_allowed on all three revision endpoints.
    for path in [
        format!("/api/internal-audits/{ia_id}/revisions?revision=1&engagementId={eng_a_id}"),
        format!("/api/management-reviews/{mr_id}/revisions?revision=1&engagementId={eng_a_id}"),
        format!("/api/nonconformities/{nc_id}/revisions?revision=1&engagementId={eng_a_id}"),
    ] {
        let (status, body) = get(&app, &path, &participant).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{path}: {body}");
        assert_eq!(body["error"], "role_not_allowed");
    }
}
