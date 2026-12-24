use super::*;

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn reviewer_sees_only_selected_records_at_pinned_revisions_and_cross_workspace_is_byte_identical_404()
 {
    let pool = pool().await;
    let app = signed_app(&pool);
    let ws_a = access::random_token().unwrap();
    let ws_b = access::random_token().unwrap();

    let op_a = sign_in_as(&pool, &app, &ws_a, "op-a", Role::Operator, &[]).await;
    let op_a2 = sign_in_as(&pool, &app, &ws_a, "op-a2", Role::Operator, &[]).await;
    let reviewer_a = sign_in_as(&pool, &app, &ws_a, "rev-a", Role::Reviewer, &[]).await;
    let tester_a = sign_in_as(&pool, &app, &ws_a, "tester-a", Role::Tester, &[]).await;
    let participant_a = sign_in_as(&pool, &app, &ws_a, "part-a", Role::Participant, &[]).await;
    let control_owner_a = sign_in_as(
        &pool,
        &app,
        &ws_a,
        "owner-a",
        Role::Operator,
        &[Preset::ControlOwner],
    )
    .await;
    let op_b = sign_in_as(&pool, &app, &ws_b, "op-b", Role::Operator, &[]).await;
    let today = today(&pool).await;

    // Seed 2 internal audits, 2 management reviews, 2 nonconformities in ws_a.
    let mut audit_ids = Vec::new();
    for (req, title) in [("a1", "Selected Audit"), ("a2", "Unselected Audit")] {
        let (status, body) = post(
            &app,
            "/api/internal-audits",
            &op_a,
            json!({
                "workspaceId": ws_a,
                "memberId": "op-a",
                "requestId": req,
                "title": title,
                "scope": "Audit scope",
                "criteria": "ISO 27001",
                "plannedDate": today,
                "auditorName": "Nadia Okafor",
                "independenceNote": "Independent auditor."
            }),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{body}");
        audit_ids.push(body["audit"]["id"].as_str().unwrap().to_owned());
    }
    // Finding 1 recorded on Audit 1 at revision 1.
    let (status, _) = post(
        &app,
        &format!("/api/internal-audits/{}/findings", audit_ids[0]),
        &op_a,
        json!({
            "workspaceId": ws_a,
            "memberId": "op-a",
            "requestId": "f1",
            "grade": "observation",
            "title": "Rev 1 finding",
            "description": "Visible in pinned rev 1."
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);

    let mut review_ids = Vec::new();
    for (req, title) in [("r1", "Selected Review"), ("r2", "Unselected Review")] {
        let (status, body) = post(
            &app,
            "/api/management-reviews",
            &op_a,
            json!({
                "workspaceId": ws_a,
                "memberId": "op-a",
                "requestId": req,
                "title": title,
                "reviewDate": today,
                "attendees": [{ "memberId": "op-a", "name": "Op A", "roleTitle": "ISMS Manager" }],
                "inputs": complete_inputs_json()
            }),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{body}");
        review_ids.push(body["review"]["id"].as_str().unwrap().to_owned());
    }

    let mut nc_ids = Vec::new();
    for (req, title) in [("n1", "Selected NC"), ("n2", "Unselected NC")] {
        let (status, body) = post(
            &app,
            "/api/nonconformities",
            &op_a,
            json!({
                "workspaceId": ws_a,
                "memberId": "op-a",
                "requestId": req,
                "sourceKind": "incident",
                "title": title,
                "description": "Description",
                "correctiveAction": "Fix it",
                "severity": "medium",
                "ownerMemberId": "op-a"
            }),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{body}");
        nc_ids.push(body["nonconformity"]["id"].as_str().unwrap().to_owned());
    }

    let mut system = json!({"workspaceId":ws_a,"memberId":"op-a","requestId":"shared-system",
        "kind":"ai_system","title":"Routing","provider":"Internal","purpose":"Sort tickets",
        "dataUsed":"Subjects","riskCategory":"limited","ownerMemberId":"op-a","linkedIds":[],
        "details":{"status":"in_use","nextReview":days_ago(today,2),"model":"Classifier",
        "organisationRole":"deployer","personalData":false,"affectedPeople":"Agents",
        "riskReason":"Suggestions only","oversight":"Manual routing"}});
    let (status, receipt) = post(&app, "/api/governance", &op_a, system.clone()).await;
    assert_eq!(status, StatusCode::CREATED, "{receipt}");
    let system_id = receipt["id"].as_str().unwrap();
    let shared = format!("/api/governance?kind=ai_system&record={system_id}");
    system["requestId"] = json!("private-system");
    let (_, private) = post(&app, "/api/governance", &op_a, system.clone()).await;
    let private_id = private["id"].as_str().unwrap();

    // An older record can keep its free-text category across edits, but cannot
    // introduce a different off-scale value or return to one after reclassification.
    let legacy_id: String = sqlx::query_scalar(
        "INSERT INTO governance_revisions (
            workspace_id, revision, kind, title, owner_member_id, provider, purpose,
            risk_category, data_used, links, actor_member_id, request_id, request_digest
         ) VALUES ($1, 1, 'ai_system', 'Legacy routing', 'op-b', 'Internal', 'Sort tickets',
                   'High risk', 'Subjects', '[]', 'op-b', 'legacy', 'legacy')
         RETURNING record_id::text",
    )
    .bind(&ws_b)
    .fetch_one(&pool)
    .await
    .unwrap();
    let legacy_path = format!("/api/governance/{legacy_id}");
    let mut legacy = system.clone();
    legacy["workspaceId"] = json!(ws_b);
    legacy["memberId"] = json!("op-b");
    legacy["ownerMemberId"] = json!("op-b");
    legacy["riskCategory"] = json!("High risk");
    assert_eq!(
        post(&app, "/api/governance", &op_b, legacy.clone()).await.0,
        StatusCode::BAD_REQUEST
    );
    for (revision, category, expected) in [
        (1, "Medium", StatusCode::BAD_REQUEST),
        (1, "High risk", StatusCode::OK),
        (2, "High risk", StatusCode::OK),
        (3, "limited", StatusCode::OK),
        (3, "High risk", StatusCode::CONFLICT),
        (4, "High risk", StatusCode::BAD_REQUEST),
        (5, "limited", StatusCode::CONFLICT),
    ] {
        legacy["expectedRevision"] = json!(revision);
        legacy["requestId"] = json!(access::random_token().unwrap());
        legacy["riskCategory"] = json!(category);
        let (status, body) = put(&app, &legacy_path, &op_b, legacy.clone()).await;
        assert_eq!(status, expected, "{body}");
        if status == StatusCode::CONFLICT {
            assert_eq!(body["error"], "revision_changed", "{body}");
        }
        if status == StatusCode::OK {
            let (_, current) = get(
                &app,
                &format!("/api/governance?kind=ai_system&record={legacy_id}"),
                &op_b,
            )
            .await;
            assert_eq!(current["records"][0]["riskCategory"], category);
        }
    }

    // Create engagement selecting ONLY index [0] of each, and release to rev-a.
    let (status, eng) = post(
        &app,
        "/api/audit-engagements",
        &op_a,
        json!({
            "workspaceId": ws_a,
            "memberId": "op-a",
            "requestId": "eng-scope",
            "governancePins":[{"id":system_id,"revision":1}],
            "title": "Scoped Review",
            "reviewerMemberId": "rev-a",
            "periodFrom": days_ago(today, 10),
            "periodUntil": days_ahead(today, 1),
            "accessStartsOn": today,
            "accessEndsOn": days_ahead(today, 10),
            "selections": [],
            "internalAuditIds": [&audit_ids[0]],
            "managementReviewIds": [&review_ids[0]],
            "nonconformityIds": [&nc_ids[0]]
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{eng}");
    let eng_id = eng["id"].as_str().unwrap().to_owned();
    for pin in [
        json!({"id":legacy_id,"revision":1}),
        json!({"id":private_id,"revision":99}),
        json!({"id":"9223372036854775807","revision":1}),
    ] {
        let add_path = format!("/api/audit-engagements/{eng_id}/evidence");
        let mut body = json!({"workspaceId": ws_a, "memberId":"op-a", "governancePins":[pin]});
        for path in [add_path.as_str(), "/api/audit-engagements"] {
            if path == "/api/audit-engagements" {
                body["requestId"] = json!("unavailable-pin");
                body["title"] = json!("Unavailable selection");
                body["periodFrom"] = json!(days_ago(today, 10));
                body["periodUntil"] = json!(days_ahead(today, 1));
                body["accessStartsOn"] = json!(today);
                body["accessEndsOn"] = json!(days_ahead(today, 10));
                body["selections"] = json!([]);
            }
            let (status, refusal) = post(&app, path, &op_a, body.clone()).await;
            assert_eq!(status, StatusCode::CONFLICT, "{refusal}");
            assert_eq!(refusal["error"], "selection_unavailable", "{refusal}");
        }
    }
    let (status, _) = post(
        &app,
        &format!("/api/audit-engagements/{eng_id}/release"),
        &op_a,
        json!({ "workspaceId": ws_a, "memberId": "op-a" }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let (_, live) = get(&app, "/api/governance?kind=ai_system&due=overdue", &op_a).await;
    assert_eq!(live["records"][0]["reviewState"], "overdue");
    system["details"]["nextReview"] = json!(days_ahead(today, 30));
    system["requestId"] = json!("edit-system");
    system["expectedRevision"] = json!(1);
    system["title"] = json!("Confidential revision");
    let edit = format!("/api/governance/{system_id}");
    assert_eq!(
        put(&app, &edit, &op_a, system.clone()).await.0,
        StatusCode::OK
    );
    // Due in 30 days: soon by default, and not once the workspace chose fewer days.
    let soon = "/api/governance?kind=ai_system&due=upcoming";
    let (_, live) = get(&app, soon, &op_a).await;
    assert_eq!(live["records"][0]["reviewState"], "due_soon");
    sqlx::query(
        "INSERT INTO workspace_notification_settings
             (workspace_id, digest_hour_utc, weekly_digest_day, due_soon_days, updated_by_member_id)
         VALUES ($1, 8, 1, 7, 'op-a')",
    )
    .bind(&ws_a)
    .execute(&pool)
    .await
    .unwrap();
    let (_, live) = get(&app, soon, &op_a).await;
    assert_eq!(live["records"], json!([]));
    assert_eq!(
        put(&app, &edit, &reviewer_a, system).await.0,
        StatusCode::FORBIDDEN
    );
    let (status, page) = get(&app, &shared, &reviewer_a).await;
    assert_eq!(status, StatusCode::OK, "{page}");
    assert_eq!(page["records"][0]["title"], "Routing");
    assert_eq!(page["records"][0]["revision"], 1);
    assert_no_active_key(&page["records"], "shared governance");
    let (status, visible) = get(
        &app,
        "/api/governance?kind=ai_system&owner=op-a&status=in_use",
        &reviewer_a,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{visible}");
    assert_eq!(visible["records"], page["records"]);
    assert_eq!(visible["owners"].as_array().unwrap().len(), 1);
    assert_no_active_key(&visible["owners"], "reviewer owner choices");
    let (status, pinned) = get(&app, &format!("{shared}&engagement={eng_id}"), &reviewer_a).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(pinned["records"][0]["revision"], 1);
    assert_eq!(page["records"][0]["reviewState"], "none");
    assert_eq!(
        page["records"][0]["details"]["nextReview"],
        json!(days_ago(today, 2))
    );
    assert_eq!(pinned["records"], page["records"]);
    let (status, overdue) = get(
        &app,
        "/api/governance?kind=ai_system&due=overdue",
        &reviewer_a,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(overdue["records"], json!([]));
    let (_, filtered) = get(
        &app,
        "/api/governance?kind=ai_system&q=Confidential",
        &reviewer_a,
    )
    .await;
    assert_eq!(filtered["records"], json!([]));
    let hidden = raw_call(
        &app,
        Method::GET,
        &format!("/api/governance?kind=ai_system&record={private_id}"),
        Some(&reviewer_a),
        None,
    )
    .await;
    assert_eq!(hidden.0, StatusCode::NOT_FOUND);
    assert_eq!(
        hidden,
        raw_call(
            &app,
            Method::GET,
            "/api/governance?kind=ai_system&record=9223372036854775807",
            Some(&reviewer_a),
            None
        )
        .await
    );

    // Mutate selected records AFTER pinning (post-pin revision + finding + effectiveness review).
    let (status, _) = post(
        &app,
        &format!("/api/internal-audits/{}/revisions", audit_ids[0]),
        &op_a,
        json!({
            "expectedRevision": 2,
            "workspaceId": ws_a,
            "memberId": "op-a",
            "requestId": "a1-rev2",
            "title": "Selected Audit — Post-Pin Revision 2",
            "scope": "Updated scope",
            "criteria": "ISO 27001",
            "plannedDate": today,
            "status": "in_progress",
            "auditorName": "Nadia Okafor",
            "independenceNote": "Independent auditor."
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let (status, _) = post(
        &app,
        &format!("/api/internal-audits/{}/findings", audit_ids[0]),
        &op_a,
        json!({
            "workspaceId": ws_a,
            "memberId": "op-a",
            "requestId": "f2",
            "grade": "opportunity",
            "title": "Rev 2 finding",
            "description": "Must stay hidden from reviewer pinned to rev 1."
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);

    let (status, _) = post(
        &app,
        &format!("/api/management-reviews/{}/revisions", review_ids[0]),
        &op_a,
        json!({
            "expectedRevision": 1,
            "workspaceId": ws_a,
            "memberId": "op-a",
            "requestId": "r1-rev2",
            "title": "Selected Review — Post-Pin Revision 2",
            "reviewDate": today,
            "attendees": [{ "memberId": "op-a", "name": "Op A", "roleTitle": "ISMS Manager" }],
            "inputs": complete_inputs_json()
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);

    let (status, _) = post(
        &app,
        &format!("/api/nonconformities/{}/revisions", nc_ids[0]),
        &op_a,
        json!({
            "expectedRevision": 1,
            "workspaceId": ws_a,
            "memberId": "op-a",
            "requestId": "n1-rev2",
            "title": "Selected NC — Post-Pin Revision 2",
            "description": "Updated",
            "correctiveAction": "Fix it",
            "ownerMemberId": "op-a",
            "dueOn": days_ahead(today, 90),
            "status": "action_completed"
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let (status, _) = post(
        &app,
        &format!("/api/nonconformities/{}/effectiveness-reviews", nc_ids[0]),
        &op_a2,
        json!({
            "workspaceId": ws_a,
            "memberId": "op-a2",
            "requestId": "n1-eff-rev2",
            "expectedRevision": 2,
            "reviewedOn": today,
            "outcome": "not_effective",
            "notes": "Post-pin effectiveness review at rev 2 must stay hidden from rev-1 reviewer."
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);

    // Reviewer sees ONLY selected records pinned at their selection-time revisions.
    let (status, rev_audits) = get(&app, "/api/internal-audits", &reviewer_a).await;
    assert_eq!(status, StatusCode::OK, "{rev_audits}");
    assert_eq!(rev_audits["audits"].as_array().unwrap().len(), 1);
    assert_eq!(rev_audits["audits"][0]["id"], audit_ids[0]);
    assert_eq!(rev_audits["audits"][0]["revision"], 2);
    assert_eq!(rev_audits["audits"][0]["title"], "Selected Audit");

    let (status, rev_audit_detail) = get(
        &app,
        &format!("/api/internal-audits/{}", audit_ids[0]),
        &reviewer_a,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{rev_audit_detail}");
    assert_eq!(rev_audit_detail["audit"]["revision"], 2);
    assert_eq!(
        rev_audit_detail["audit"]["findings"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    assert_eq!(
        rev_audit_detail["audit"]["findings"][0]["title"],
        "Rev 1 finding"
    );

    let (status, rev_audit_revs) = get(
        &app,
        &format!("/api/internal-audits/{}/revisions", audit_ids[0]),
        &reviewer_a,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{rev_audit_revs}");
    assert_eq!(rev_audit_revs["revisions"].as_array().unwrap().len(), 2);

    let (status, rev_reviews) = get(&app, "/api/management-reviews", &reviewer_a).await;
    assert_eq!(status, StatusCode::OK, "{rev_reviews}");
    assert_eq!(rev_reviews["reviews"].as_array().unwrap().len(), 1);
    assert_eq!(rev_reviews["reviews"][0]["id"], review_ids[0]);
    assert_eq!(rev_reviews["reviews"][0]["revision"], 1);
    assert_eq!(rev_reviews["reviews"][0]["title"], "Selected Review");

    let (status, rev_review_detail) = get(
        &app,
        &format!("/api/management-reviews/{}", review_ids[0]),
        &reviewer_a,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{rev_review_detail}");
    assert_eq!(rev_review_detail["review"]["revision"], 1);
    assert_eq!(rev_review_detail["review"]["title"], "Selected Review");

    let (status, rev_ncs) = get(&app, "/api/nonconformities", &reviewer_a).await;
    assert_eq!(status, StatusCode::OK, "{rev_ncs}");
    assert_eq!(rev_ncs["nonconformities"].as_array().unwrap().len(), 1);
    assert_eq!(rev_ncs["nonconformities"][0]["id"], nc_ids[0]);
    assert_eq!(rev_ncs["nonconformities"][0]["revision"], 1);

    let (status, rev_nc_detail) = get(
        &app,
        &format!("/api/nonconformities/{}", nc_ids[0]),
        &reviewer_a,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{rev_nc_detail}");
    assert_eq!(rev_nc_detail["nonconformity"]["revision"], 1);
    assert_eq!(
        rev_nc_detail["nonconformity"]["effectivenessReviews"]
            .as_array()
            .unwrap()
            .len(),
        0
    );

    // Unselected records answer 404 byte-identical to missing for the reviewer.
    for (unselected, missing) in [
        (
            format!("/api/internal-audits/{}", audit_ids[1]),
            "/api/internal-audits/99999999".to_owned(),
        ),
        (
            format!("/api/management-reviews/{}", review_ids[1]),
            "/api/management-reviews/99999999".to_owned(),
        ),
        (
            format!("/api/nonconformities/{}", nc_ids[1]),
            "/api/nonconformities/99999999".to_owned(),
        ),
    ] {
        let (s1, b1, _) = raw_call(&app, Method::GET, &unselected, Some(&reviewer_a), None).await;
        let (s2, b2, _) = raw_call(&app, Method::GET, &missing, Some(&reviewer_a), None).await;
        assert_eq!(s1, StatusCode::NOT_FOUND, "{unselected}");
        assert_eq!(s2, StatusCode::NOT_FOUND, "{missing}");
        assert_eq!(b1, b2, "{unselected} vs {missing}");
    }

    // Cross-workspace reads answer 404 byte-identical to missing.
    for (foreign_path, missing_path) in [
        (
            format!("/api/internal-audits/{}", audit_ids[0]),
            "/api/internal-audits/99999999".to_owned(),
        ),
        (
            format!("/api/internal-audits/{}/revisions", audit_ids[0]),
            "/api/internal-audits/99999999/revisions".to_owned(),
        ),
        (
            format!("/api/management-reviews/{}", review_ids[0]),
            "/api/management-reviews/99999999".to_owned(),
        ),
        (
            format!("/api/management-reviews/{}/revisions", review_ids[0]),
            "/api/management-reviews/99999999/revisions".to_owned(),
        ),
        (
            format!("/api/nonconformities/{}", nc_ids[0]),
            "/api/nonconformities/99999999".to_owned(),
        ),
        (
            format!("/api/nonconformities/{}/revisions", nc_ids[0]),
            "/api/nonconformities/99999999/revisions".to_owned(),
        ),
    ] {
        let (s1, b1, _) = raw_call(&app, Method::GET, &foreign_path, Some(&op_b), None).await;
        let (s2, b2, _) = raw_call(&app, Method::GET, &missing_path, Some(&op_b), None).await;
        assert_eq!(s1, StatusCode::NOT_FOUND, "{foreign_path}");
        assert_eq!(s2, StatusCode::NOT_FOUND, "{missing_path}");
        assert_eq!(b1, b2, "{foreign_path} vs {missing_path}");
    }

    // Cross-workspace engagement pinning is refused (409 selection_unavailable).
    let (status, cross_pin) = post(
        &app,
        "/api/audit-engagements",
        &op_b,
        json!({
            "workspaceId": ws_b,
            "memberId": "op-b",
            "requestId": "eng-b-cross",
            "title": "Cross Workspace Pin Attempt",
            "periodFrom": days_ago(today, 5),
            "periodUntil": days_ahead(today, 1),
            "accessStartsOn": today,
            "accessEndsOn": days_ahead(today, 5),
            "selections": [],
            "internalAuditIds": [&audit_ids[0]]
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{cross_pin}");
    assert_eq!(cross_pin["error"], "selection_unavailable");

    // Non-admitted roles & presets receive 403 role_not_allowed.
    let forbidden = (
        StatusCode::FORBIDDEN,
        json!({ "error": "role_not_allowed" }),
    );
    assert_eq!(
        get(&app, "/api/governance/cadence", &reviewer_a).await,
        forbidden
    );
    for cookie in [&tester_a, &participant_a] {
        for path in [
            "/api/governance/cadence",
            "/api/internal-audits",
            "/api/management-reviews",
            "/api/nonconformities",
        ] {
            assert_eq!(get(&app, path, cookie).await, forbidden, "{path}");
        }
    }
    for path in [
        "/api/governance/cadence",
        "/api/internal-audits",
        "/api/management-reviews",
    ] {
        assert_eq!(get(&app, path, &control_owner_a).await, forbidden, "{path}");
    }
    let (status, owner_ncs) = get(&app, "/api/nonconformities", &control_owner_a).await;
    assert_eq!(status, StatusCode::OK, "{owner_ncs}");
    assert_eq!(owner_ncs["total"], 0, "{owner_ncs}");
    assert!(owner_ncs["nonconformities"].as_array().unwrap().is_empty());

    // Reviewer read events were recorded against the open engagement.
    let read_events: Vec<String> = sqlx::query_scalar(
        "SELECT DISTINCT kind FROM access_events
         WHERE workspace_id = $1 AND member_id = 'rev-a' AND audit_engagement_id = $2
         ORDER BY kind",
    )
    .bind(&ws_a)
    .bind(&eng_id)
    .fetch_all(&pool)
    .await
    .unwrap();
    assert!(
        read_events.contains(&"audit_internal_audit_read".to_owned()),
        "{read_events:?}"
    );
    assert!(
        read_events.contains(&"audit_management_review_read".to_owned()),
        "{read_events:?}"
    );
    assert!(
        read_events.contains(&"audit_nonconformity_read".to_owned()),
        "{read_events:?}"
    );

    // Open a second engagement for rev-a selecting only review_ids[1], then revoke eng_id:
    // rev-a stays signed in via the second engagement, immediately loses access to audit_ids[0],
    // and once the second engagement is also revoked their session ends (401).
    let (status, eng2) = post(
        &app,
        "/api/audit-engagements",
        &op_a,
        json!({
            "workspaceId": ws_a,
            "memberId": "op-a",
            "requestId": "eng-scope-2",
            "title": "Second Scoped Review",
            "reviewerMemberId": "rev-a",
            "periodFrom": days_ago(today, 10),
            "periodUntil": days_ahead(today, 1),
            "accessStartsOn": today,
            "accessEndsOn": days_ahead(today, 10),
            "selections": [],
            "managementReviewIds": [&review_ids[1]]
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{eng2}");
    let eng2_id = eng2["id"].as_str().unwrap().to_owned();
    let (status, _) = post(
        &app,
        &format!("/api/audit-engagements/{eng2_id}/release"),
        &op_a,
        json!({ "workspaceId": ws_a, "memberId": "op-a" }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let (status, _) = post(
        &app,
        &format!("/api/audit-engagements/{eng_id}/revoke"),
        &op_a,
        json!({ "workspaceId": ws_a, "memberId": "op-a" }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    assert_eq!(
        get(&app, &shared, &reviewer_a).await.0,
        StatusCode::NOT_FOUND
    );
    let (status, after_revoke) = get(&app, "/api/internal-audits", &reviewer_a).await;
    assert_eq!(status, StatusCode::OK, "{after_revoke}");
    assert!(after_revoke["audits"].as_array().unwrap().is_empty());
    let (status, _) = get(
        &app,
        &format!("/api/internal-audits/{}", audit_ids[0]),
        &reviewer_a,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    // Revoking the final engagement ends the reviewer's session.
    let (status, _) = post(
        &app,
        &format!("/api/audit-engagements/{eng2_id}/revoke"),
        &op_a,
        json!({ "workspaceId": ws_a, "memberId": "op-a" }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, _) = get(&app, "/api/internal-audits", &reviewer_a).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}
