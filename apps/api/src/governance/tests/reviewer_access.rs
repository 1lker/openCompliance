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

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn reviewer_linked_and_source_records_only_expose_selected_items_at_pinned_revisions() {
    let pool = pool().await;
    let app = signed_app(&pool);
    let workspace = access::random_token().unwrap();
    let priya = sign_in_as(&pool, &app, &workspace, "priya", Role::Operator, &[]).await;
    let ines = sign_in_as(&pool, &app, &workspace, "ines", Role::Reviewer, &[]).await;
    let today = today(&pool).await;

    let (status, sel_audit) = post(
        &app,
        "/api/internal-audits",
        &priya,
        json!({
            "workspaceId": workspace,
            "memberId": "priya",
            "requestId": "iso-audit-selected",
            "title": "Selected Audit Rev 1",
            "scope": "Selected scope",
            "criteria": "ISO 27001",
            "plannedDate": today,
            "auditorName": "Nadia Okafor",
            "independenceNote": "Independent."
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{sel_audit}");
    let audit_sel_id = sel_audit["audit"]["id"].as_str().unwrap().to_owned();

    let (status, sel_finding) = post(
        &app,
        &format!("/api/internal-audits/{audit_sel_id}/findings"),
        &priya,
        json!({
            "workspaceId": workspace,
            "memberId": "priya",
            "requestId": "iso-finding-selected",
            "grade": "minor_nonconformity",
            "title": "Selected Audit Finding",
            "description": "Pinned finding on selected audit."
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{sel_finding}");
    let finding_sel_id = sel_finding["audit"]["findings"][0]["id"]
        .as_str()
        .unwrap()
        .to_owned();

    let (status, unsel_audit) = post(
        &app,
        "/api/internal-audits",
        &priya,
        json!({
            "workspaceId": workspace,
            "memberId": "priya",
            "requestId": "iso-audit-unselected",
            "title": "Secret Unselected Audit",
            "scope": "Private scope",
            "criteria": "ISO 27001",
            "plannedDate": today,
            "auditorName": "Nadia Okafor",
            "independenceNote": "Independent."
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{unsel_audit}");
    let audit_unsel_id = unsel_audit["audit"]["id"].as_str().unwrap().to_owned();

    let (status, unsel_finding) = post(
        &app,
        &format!("/api/internal-audits/{audit_unsel_id}/findings"),
        &priya,
        json!({
            "workspaceId": workspace,
            "memberId": "priya",
            "requestId": "iso-finding-unselected",
            "grade": "minor_nonconformity",
            "title": "Secret Unselected Finding",
            "description": "Must never leak to reviewer."
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{unsel_finding}");
    let finding_unsel_id = unsel_finding["audit"]["findings"][0]["id"]
        .as_str()
        .unwrap()
        .to_owned();

    // Selected NC references the UNSELECTED audit, and unselected NC references the SELECTED audit.
    let (status, sel_nc) = post(
        &app,
        "/api/nonconformities",
        &priya,
        json!({
            "workspaceId": workspace,
            "memberId": "priya",
            "requestId": "iso-nc-selected",
            "sourceKind": "internal_audit",
            "internalAuditId": &audit_unsel_id,
            "internalAuditFindingId": &finding_unsel_id,
            "title": "Selected NC Rev 1",
            "description": "Pinned NC referencing an unselected audit.",
            "severity": "medium",
            "ownerMemberId": "priya"
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{sel_nc}");
    let nc_sel_id = sel_nc["nonconformity"]["id"].as_str().unwrap().to_owned();

    let (status, unsel_nc) = post(
        &app,
        "/api/nonconformities",
        &priya,
        json!({
            "workspaceId": workspace,
            "memberId": "priya",
            "requestId": "iso-nc-unselected",
            "sourceKind": "internal_audit",
            "internalAuditId": &audit_sel_id,
            "internalAuditFindingId": &finding_sel_id,
            "title": "Secret Unselected NC",
            "description": "Unselected NC referencing the selected audit.",
            "severity": "medium",
            "ownerMemberId": "priya"
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{unsel_nc}");
    let nc_unsel_id = unsel_nc["nonconformity"]["id"].as_str().unwrap().to_owned();

    // Management review links BOTH selected and unselected audits and nonconformities.
    let (status, sel_review) = post(
        &app,
        "/api/management-reviews",
        &priya,
        json!({
            "workspaceId": workspace,
            "memberId": "priya",
            "requestId": "iso-review-selected",
            "title": "Selected Management Review",
            "reviewDate": today,
            "attendees": [{ "memberId": "priya", "name": "Priya Shah", "roleTitle": "ISMS Manager" }],
            "inputs": complete_inputs_json(),
            "internalAuditIds": [&audit_sel_id, &audit_unsel_id],
            "nonconformityIds": [&nc_sel_id, &nc_unsel_id]
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{sel_review}");
    let review_sel_id = sel_review["review"]["id"].as_str().unwrap().to_owned();

    let (status, eng) = post(
        &app,
        "/api/audit-engagements",
        &priya,
        json!({
            "workspaceId": workspace,
            "memberId": "priya",
            "requestId": "iso-eng",
            "title": "Isolation Verification Audit",
            "reviewerMemberId": "ines",
            "periodFrom": days_ago(today, 5),
            "periodUntil": days_ahead(today, 1),
            "accessStartsOn": today,
            "accessEndsOn": days_ahead(today, 10),
            "selections": [],
            "internalAuditIds": [&audit_sel_id],
            "managementReviewIds": [&review_sel_id],
            "nonconformityIds": [&nc_sel_id]
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{eng}");
    let eng_id = eng["id"].as_str().unwrap().to_owned();
    let (status, _) = post(
        &app,
        &format!("/api/audit-engagements/{eng_id}/release"),
        &priya,
        json!({ "workspaceId": workspace, "memberId": "priya" }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // Mutate selected audit & selected NC after pinning (post-pin revisions must not leak to reviewer).
    let (status, _) = post(
        &app,
        &format!("/api/internal-audits/{audit_sel_id}/revisions"),
        &priya,
        json!({
            "expectedRevision": 2,
            "workspaceId": workspace,
            "memberId": "priya",
            "requestId": "iso-audit-selected-rev2",
            "title": "Selected Audit Post-Pin Rev 2",
            "scope": "Updated scope",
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
        &format!("/api/nonconformities/{nc_sel_id}/revisions"),
        &priya,
        json!({
            "expectedRevision": 1,
            "workspaceId": workspace,
            "memberId": "priya",
            "requestId": "iso-nc-selected-rev2",
            "title": "Selected NC Post-Pin Rev 2",
            "description": "Post-pin update",
            "ownerMemberId": "priya",
            "dueOn": days_ahead(today, 90),
            "status": "action_completed"
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);

    // Operator sees all linked/source records at their latest revisions.
    let (status, op_review) = get(
        &app,
        &format!("/api/management-reviews/{review_sel_id}"),
        &priya,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{op_review}");
    assert_eq!(
        op_review["review"]["linkedAudits"]
            .as_array()
            .unwrap()
            .len(),
        2
    );
    assert_eq!(
        op_review["review"]["linkedNonconformities"]
            .as_array()
            .unwrap()
            .len(),
        2
    );

    let (status, op_nc) = get(&app, &format!("/api/nonconformities/{nc_sel_id}"), &priya).await;
    assert_eq!(status, StatusCode::OK, "{op_nc}");
    assert_eq!(
        op_nc["nonconformity"]["internalAuditSource"]["auditId"],
        audit_unsel_id
    );

    // Reviewer standalone endpoints & engagement detail see ONLY selected linked/source records at rev 1.
    let (status, rev_review) = get(
        &app,
        &format!("/api/management-reviews/{review_sel_id}"),
        &ines,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{rev_review}");
    let (status, eng_detail) = get(&app, &format!("/api/audit-engagements/{eng_id}"), &ines).await;
    assert_eq!(status, StatusCode::OK, "{eng_detail}");

    for review_obj in [&rev_review["review"], &eng_detail["managementReviews"][0]] {
        let audits = review_obj["linkedAudits"].as_array().unwrap();
        assert_eq!(audits.len(), 1, "{review_obj}");
        assert_eq!(audits[0]["id"], audit_sel_id);
        assert_eq!(audits[0]["title"], "Selected Audit Rev 1");

        let ncs = review_obj["linkedNonconformities"].as_array().unwrap();
        assert_eq!(ncs.len(), 1, "{review_obj}");
        assert_eq!(ncs[0]["id"], nc_sel_id);
        assert_eq!(ncs[0]["title"], "Selected NC Rev 1");
    }

    let (status, rev_nc) = get(&app, &format!("/api/nonconformities/{nc_sel_id}"), &ines).await;
    assert_eq!(status, StatusCode::OK, "{rev_nc}");
    assert!(rev_nc["nonconformity"]["internalAuditSource"].is_null());
    assert!(eng_detail["nonconformities"][0]["internalAuditSource"].is_null());

    let (status, rev_audit) =
        get(&app, &format!("/api/internal-audits/{audit_sel_id}"), &ines).await;
    assert_eq!(status, StatusCode::OK, "{rev_audit}");
    assert_eq!(
        rev_audit["audit"]["findings"][0]["nonconformityIds"],
        json!([])
    );
    assert_eq!(
        eng_detail["internalAudits"][0]["findings"][0]["nonconformityIds"],
        json!([])
    );

    // Operator responses include `active` on PersonRef; reviewer responses omit `active` everywhere.
    assert!(op_review["review"]["revisedBy"]["active"].is_boolean());
    assert!(op_nc["nonconformity"]["owner"]["active"].is_boolean());
    assert_no_active_key(&rev_audit["audit"], "reviewer internal audit detail");
    assert_no_active_key(&rev_review["review"], "reviewer management review detail");
    assert_no_active_key(&rev_nc["nonconformity"], "reviewer nonconformity detail");
    assert_no_active_key(&eng_detail, "reviewer engagement detail");

    let (status, rev_ia_list) = get(&app, "/api/internal-audits", &ines).await;
    assert_eq!(status, StatusCode::OK, "{rev_ia_list}");
    assert_no_active_key(&rev_ia_list["audits"], "reviewer internal audits list");

    let (status, rev_mr_list) = get(&app, "/api/management-reviews", &ines).await;
    assert_eq!(status, StatusCode::OK, "{rev_mr_list}");
    assert_no_active_key(&rev_mr_list["reviews"], "reviewer management reviews list");

    let (status, rev_nc_list) = get(&app, "/api/nonconformities", &ines).await;
    assert_eq!(status, StatusCode::OK, "{rev_nc_list}");
    assert_no_active_key(
        &rev_nc_list["nonconformities"],
        "reviewer nonconformities list",
    );
    assert!(rev_nc_list["nonconformities"][0]["internalAuditId"].is_null());

    let (status, rev_nc_revs) = get(
        &app,
        &format!("/api/nonconformities/{nc_sel_id}/revisions"),
        &ines,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{rev_nc_revs}");
    assert_no_active_key(
        &rev_nc_revs["revisions"],
        "reviewer nonconformity revisions",
    );
    assert!(rev_nc_revs["revisions"][0]["internalAuditId"].is_null());

    // Signed handoff export for reviewer also omits `active` on every governance PersonRef.
    let (status, handoff) = post(
        &app,
        &format!("/api/audit-engagements/{eng_id}/export"),
        &ines,
        json!({ "workspaceId": workspace, "memberId": "ines" }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{handoff}");
    assert_no_active_key(&handoff["internalAudits"], "handoff internal audits");
    assert_no_active_key(&handoff["managementReviews"], "handoff management reviews");
    assert_no_active_key(&handoff["nonconformities"], "handoff nonconformities");

    // Unselected records' `/revisions` endpoints return 404 to the reviewer.
    for path in [
        format!("/api/internal-audits/{audit_unsel_id}/revisions"),
        format!("/api/nonconformities/{nc_unsel_id}/revisions"),
    ] {
        let (status, _) = get(&app, &path, &ines).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "unselected {path}");
    }

    // Unselected evidenceDocument, checkSource, managementReviewSource, and engagementSource are
    // visible to operators but redacted to null for reviewers.
    let lena = sign_in_as(&pool, &app, &workspace, "lena", Role::Operator, &[]).await;
    let doc_id: i64 = sqlx::query_scalar(
        "INSERT INTO evidence_documents
            (workspace_id, title, classification, owner_member_id, created_by_member_id, request_id)
         VALUES ($1, 'Unselected Effectiveness Evidence', 'internal', 'priya', 'priya', 'doc-unsel-1')
         RETURNING id",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO evidence_document_versions
            (workspace_id, document_id, version, content_digest, size_bytes, content_type, file_name, uploaded_by_member_id, request_id)
         VALUES ($1, $2, 1, repeat('a', 64), 128, 'application/pdf', 'proof.pdf', 'priya', 'doc-unsel-v1')",
    )
    .bind(&workspace)
    .bind(doc_id)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO checks (workspace_id, id, title, description, repository, checked_at, status, rule)
         VALUES ($1, 'chk-unsel-1', 'Unselected Failed Check', 'Synthetic', 'acme/api', statement_timestamp(), 'failed'::check_status, 'rule')",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();

    let (status, unsel_mr) = post(
        &app,
        "/api/management-reviews",
        &priya,
        json!({
            "workspaceId": workspace,
            "memberId": "priya",
            "requestId": "mr-unsel-src",
            "title": "Unselected Source Review",
            "reviewDate": today,
            "attendees": [{ "name": "Priya", "roleTitle": "ISMS Manager" }],
            "inputs": complete_inputs_json()
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{unsel_mr}");
    let unsel_mr_id = unsel_mr["review"]["id"].as_str().unwrap().to_owned();
    let (status, _) = get(
        &app,
        &format!("/api/management-reviews/{unsel_mr_id}/revisions"),
        &ines,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    // Nonconformity from unselected failed check + effectiveness review with unselected document.
    let (status, chk_nc) = post(
        &app,
        "/api/nonconformities",
        &priya,
        json!({
            "workspaceId": workspace,
            "memberId": "priya",
            "requestId": "nc-unsel-chk",
            "sourceKind": "failed_check",
            "checkId": "chk-unsel-1",
            "title": "Check Source NC",
            "description": "Linked to unselected check",
            "severity": "medium",
            "ownerMemberId": "priya"
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{chk_nc}");
    let chk_nc_id = chk_nc["nonconformity"]["id"].as_str().unwrap().to_owned();
    let (status, chk_nc_done) = post(
        &app,
        &format!("/api/nonconformities/{chk_nc_id}/revisions"),
        &priya,
        json!({
            "workspaceId": workspace,
            "memberId": "priya",
            "requestId": "nc-unsel-chk-done",
            "expectedRevision": 1,
            "title": "Check Source NC",
            "description": "Linked to unselected check",
            "correctiveAction": "Enforced required check on repository",
            "ownerMemberId": "priya",
            "dueOn": days_ahead(today, 90),
            "status": "action_completed"
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{chk_nc_done}");
    let (status, eff_res) = post(
        &app,
        &format!("/api/nonconformities/{chk_nc_id}/effectiveness-reviews"),
        &lena,
        json!({
            "workspaceId": workspace,
            "memberId": "lena",
            "requestId": "eff-unsel-doc",
            "reviewedOn": today,
            "outcome": "effective",
            "notes": "Verified with unselected doc.",
            "evidenceDocumentId": doc_id.to_string(),
            "evidenceDocumentVersion": 1
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{eff_res}");

    // Nonconformity from unselected management review.
    let (status, mr_nc) = post(
        &app,
        "/api/nonconformities",
        &priya,
        json!({
            "workspaceId": workspace,
            "memberId": "priya",
            "requestId": "nc-unsel-mr",
            "sourceKind": "review",
            "managementReviewId": &unsel_mr_id,
            "title": "Review Source NC",
            "description": "Linked to unselected review",
            "severity": "medium",
            "ownerMemberId": "priya"
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{mr_nc}");
    let mr_nc_id = mr_nc["nonconformity"]["id"].as_str().unwrap().to_owned();

    // Nonconformity from an unselected engagement exception disposition.
    let (_, unsel_chk_rev) = get(&app, "/api/checks/chk-unsel-1/review", &priya).await;
    let (status, other_eng) = post(
        &app,
        "/api/audit-engagements",
        &priya,
        json!({
            "workspaceId": workspace,
            "memberId": "priya",
            "requestId": "eng-unsel-src",
            "title": "Other Auditor Engagement",
            "reviewerMemberId": "ines",
            "periodFrom": days_ago(today, 7),
            "periodUntil": days_ahead(today, 1),
            "accessStartsOn": today,
            "accessEndsOn": days_ahead(today, 14),
            "selections": [{
                "kind": "check",
                "checkId": "chk-unsel-1",
                "evidenceRevisionDigest": unsel_chk_rev["evidenceRevisionDigest"]
            }]
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{other_eng}");
    let other_eng_id = other_eng["id"].as_str().unwrap().to_owned();
    let (status, _) = post(
        &app,
        &format!("/api/audit-engagements/{other_eng_id}/release"),
        &priya,
        json!({ "workspaceId": workspace, "memberId": "priya" }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, exc_disp) = post(
        &app,
        &format!("/api/audit-engagements/{other_eng_id}/feedback"),
        &ines,
        json!({
            "workspaceId": workspace,
            "memberId": "ines",
            "requestId": "fb-unsel-exc",
            "action": "disposition",
            "selection": {
                "kind": "check",
                "checkId": "chk-unsel-1",
                "evidenceRevisionDigest": unsel_chk_rev["evidenceRevisionDigest"]
            },
            "disposition": "exception_noted",
            "rationale": "Exception in other engagement."
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{exc_disp}");
    let exc_feedback_id = exc_disp["id"].as_str().unwrap().to_owned();
    let (status, exc_nc) = post(
        &app,
        &format!("/api/audit-engagements/{other_eng_id}/feedback/{exc_feedback_id}/nonconformity"),
        &priya,
        json!({
            "workspaceId": workspace,
            "memberId": "priya",
            "requestId": "nc-from-other-eng",
            "title": "Other Engagement Exception NC",
            "description": "From other engagement",
            "severity": "medium",
            "ownerMemberId": "priya"
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{exc_nc}");
    let exc_nc_id = exc_nc["nonconformity"]["id"].as_str().unwrap().to_owned();

    // Complete `other_eng` so reviewer no longer has access to `other_eng` or `chk-unsel-1`.
    let (status, _) = post(
        &app,
        &format!("/api/audit-engagements/{other_eng_id}/complete"),
        &priya,
        json!({ "workspaceId": workspace, "memberId": "priya" }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // Pin all three nonconformities to `eng_id` (none of their sources or evidence docs are pinned).
    let (status, _) = post(
        &app,
        &format!("/api/audit-engagements/{eng_id}/evidence"),
        &priya,
        json!({
            "workspaceId": workspace,
            "memberId": "priya",
            "nonconformityIds": [&chk_nc_id, &mr_nc_id, &exc_nc_id]
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);

    // Operator sees all sources and evidence documents; reviewer sees null for all unselected refs.
    let (status, op_chk_nc) = get(&app, &format!("/api/nonconformities/{chk_nc_id}"), &priya).await;
    assert_eq!(status, StatusCode::OK, "{op_chk_nc}");
    assert_eq!(
        op_chk_nc["nonconformity"]["checkSource"]["checkId"],
        "chk-unsel-1"
    );
    assert_eq!(
        op_chk_nc["nonconformity"]["effectivenessReviews"][0]["evidenceDocument"]["documentId"],
        doc_id.to_string()
    );
    let (status, rev_chk_nc) = get(&app, &format!("/api/nonconformities/{chk_nc_id}"), &ines).await;
    assert_eq!(status, StatusCode::OK, "{rev_chk_nc}");
    assert!(rev_chk_nc["nonconformity"]["checkSource"].is_null());
    assert!(rev_chk_nc["nonconformity"]["effectivenessReviews"][0]["evidenceDocument"].is_null());
    assert_no_active_key(&rev_chk_nc["nonconformity"], "reviewer chk_nc");

    let (status, op_mr_nc) = get(&app, &format!("/api/nonconformities/{mr_nc_id}"), &priya).await;
    assert_eq!(status, StatusCode::OK, "{op_mr_nc}");
    assert_eq!(
        op_mr_nc["nonconformity"]["managementReviewSource"]["reviewId"],
        unsel_mr_id
    );
    let (status, rev_mr_nc) = get(&app, &format!("/api/nonconformities/{mr_nc_id}"), &ines).await;
    assert_eq!(status, StatusCode::OK, "{rev_mr_nc}");
    assert!(rev_mr_nc["nonconformity"]["managementReviewSource"].is_null());

    let (status, op_exc_nc) = get(&app, &format!("/api/nonconformities/{exc_nc_id}"), &priya).await;
    assert_eq!(status, StatusCode::OK, "{op_exc_nc}");
    assert_eq!(
        op_exc_nc["nonconformity"]["engagementSource"]["engagementId"],
        other_eng_id
    );
    let (status, rev_exc_nc) = get(&app, &format!("/api/nonconformities/{exc_nc_id}"), &ines).await;
    assert_eq!(status, StatusCode::OK, "{rev_exc_nc}");
    assert!(rev_exc_nc["nonconformity"]["engagementSource"].is_null());

    // Reviewer list redacts flat checkId, managementReviewId, and auditEngagementId for unselected sources.
    let (status, rev_nc_list2) = get(&app, "/api/nonconformities", &ines).await;
    assert_eq!(status, StatusCode::OK, "{rev_nc_list2}");
    for row in rev_nc_list2["nonconformities"].as_array().unwrap() {
        assert!(row["internalAuditId"].is_null(), "{row}");
        assert!(row["checkId"].is_null(), "{row}");
        assert!(row["managementReviewId"].is_null(), "{row}");
        assert!(row["auditEngagementId"].is_null(), "{row}");
        assert!(row["auditFeedbackId"].is_null(), "{row}");
    }

    // Completing (closing) an engagement removes reviewer access to its pinned governance records:
    // create an empty open engagement to keep the reviewer's session alive while `eng_id` completes.
    let (status, keepalive_eng) = post(
        &app,
        "/api/audit-engagements",
        &priya,
        json!({
            "workspaceId": workspace,
            "memberId": "priya",
            "requestId": "eng-keepalive",
            "title": "Keepalive Engagement",
            "reviewerMemberId": "ines",
            "periodFrom": days_ago(today, 7),
            "periodUntil": days_ahead(today, 1),
            "accessStartsOn": today,
            "accessEndsOn": days_ahead(today, 14),
            "selections": [{
                "kind": "check",
                "checkId": "chk-unsel-1",
                "evidenceRevisionDigest": unsel_chk_rev["evidenceRevisionDigest"]
            }]
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{keepalive_eng}");
    let keepalive_id = keepalive_eng["id"].as_str().unwrap().to_owned();
    let (status, _) = post(
        &app,
        &format!("/api/audit-engagements/{keepalive_id}/release"),
        &priya,
        json!({ "workspaceId": workspace, "memberId": "priya" }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let (status, _) = post(
        &app,
        &format!("/api/audit-engagements/{eng_id}/complete"),
        &priya,
        json!({ "workspaceId": workspace, "memberId": "priya" }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    for path in [
        format!("/api/internal-audits/{audit_sel_id}"),
        format!("/api/internal-audits/{audit_sel_id}/revisions"),
        format!("/api/management-reviews/{review_sel_id}"),
        format!("/api/management-reviews/{review_sel_id}/revisions"),
        format!("/api/nonconformities/{nc_sel_id}"),
        format!("/api/nonconformities/{nc_sel_id}/revisions"),
    ] {
        let (status, _) = get(&app, &path, &ines).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "after complete {path}");
    }
    let (status, after_close_ia) = get(&app, "/api/internal-audits", &ines).await;
    assert_eq!(status, StatusCode::OK);
    assert!(after_close_ia["audits"].as_array().unwrap().is_empty());

    // Completing the final engagement ends the reviewer's access with 401.
    let (status, _) = post(
        &app,
        &format!("/api/audit-engagements/{keepalive_id}/complete"),
        &priya,
        json!({ "workspaceId": workspace, "memberId": "priya" }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, _) = get(&app, "/api/internal-audits", &ines).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}
