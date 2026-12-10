use super::*;

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn auditor_exception_noted_disposition_converts_into_linked_nonconformity() {
    let pool = pool().await;
    let app = signed_app(&pool);
    let workspace = access::random_token().unwrap();
    let priya = sign_in_as(&pool, &app, &workspace, "priya", Role::Operator, &[]).await;
    let ines = sign_in_as(&pool, &app, &workspace, "ines", Role::Reviewer, &[]).await;
    let today = today(&pool).await;

    // Insert two checks (one passed, one failed) within the engagement period.
    for (check_id, title, status_val) in [
        ("chk-pass", "Branch protection enabled", "passed"),
        ("chk-fail", "Production change approval", "failed"),
    ] {
        sqlx::query(
            "INSERT INTO checks (workspace_id, id, title, description, repository, checked_at, status, rule)
             VALUES ($1, $2, $3, 'Synthetic check', 'northwind/api', statement_timestamp(), $4::check_status, 'rule')",
        )
        .bind(&workspace)
        .bind(check_id)
        .bind(title)
        .bind(status_val)
        .execute(&pool)
        .await
        .unwrap();
    }

    let (_, pass_rev) = get(&app, "/api/checks/chk-pass/review", &priya).await;
    let (_, fail_rev) = get(&app, "/api/checks/chk-fail/review", &priya).await;
    let pass_sel = json!({
        "kind": "check",
        "checkId": "chk-pass",
        "evidenceRevisionDigest": pass_rev["evidenceRevisionDigest"]
    });
    let fail_sel = json!({
        "kind": "check",
        "checkId": "chk-fail",
        "evidenceRevisionDigest": fail_rev["evidenceRevisionDigest"]
    });

    let (status, eng) = post(
        &app,
        "/api/audit-engagements",
        &priya,
        json!({
            "workspaceId": workspace,
            "memberId": "priya",
            "requestId": "eng-exc-1",
            "title": "SOC 2 Type II Audit",
            "reviewerMemberId": "ines",
            "periodFrom": days_ago(today, 7),
            "periodUntil": days_ahead(today, 1),
            "accessStartsOn": today,
            "accessEndsOn": days_ahead(today, 30),
            "selections": [&pass_sel, &fail_sel]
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

    let (status, accepted_fb) = post(
        &app,
        &format!("/api/audit-engagements/{eng_id}/feedback"),
        &ines,
        json!({
            "workspaceId": workspace,
            "memberId": "ines",
            "requestId": "fb-accept",
            "action": "disposition",
            "selection": &pass_sel,
            "disposition": "accepted",
            "rationale": "Evidence complete."
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{accepted_fb}");
    let accepted_id = accepted_fb["id"].as_str().unwrap().to_owned();

    let (status, exception_fb) = post(
        &app,
        &format!("/api/audit-engagements/{eng_id}/feedback"),
        &ines,
        json!({
            "workspaceId": workspace,
            "memberId": "ines",
            "requestId": "fb-exception",
            "action": "disposition",
            "selection": &fail_sel,
            "disposition": "exception_noted",
            "rationale": "Production merge lacked independent second approval."
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{exception_fb}");
    let exception_id = exception_fb["id"].as_str().unwrap().to_owned();

    // Non-exception disposition cannot be converted into a nonconformity.
    let (status, wrong_disp) = post(
        &app,
        &format!("/api/audit-engagements/{eng_id}/feedback/{accepted_id}/nonconformity"),
        &priya,
        json!({
            "workspaceId": workspace,
            "memberId": "priya",
            "requestId": "nc-from-accepted",
            "severity": "medium",
            "ownerMemberId": "priya"
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{wrong_disp}");
    assert_eq!(wrong_disp["error"], "disposition_not_exception_noted");

    // Turning exception_noted into a nonconformity links back to the engagement item (Acceptance 4).
    let body = json!({
        "workspaceId": workspace,
        "memberId": "priya",
        "requestId": "nc-from-exception",
        "severity": "high",
        "ownerMemberId": "priya",
        "correctiveAction": "Enforce branch protection requiring independent review."
    });
    let (status, raised) = post(
        &app,
        &format!("/api/audit-engagements/{eng_id}/feedback/{exception_id}/nonconformity"),
        &priya,
        body.clone(),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{raised}");
    let nc = &raised["nonconformity"];
    assert_eq!(nc["sourceKind"], "external_audit");
    assert_eq!(nc["engagementSource"]["engagementId"], eng_id);
    assert_eq!(nc["engagementSource"]["feedbackId"], exception_id);
    assert_eq!(nc["engagementSource"]["selection"]["kind"], "check");
    assert_eq!(nc["engagementSource"]["selection"]["checkId"], "chk-fail");
    assert_eq!(
        nc["description"],
        "Production merge lacked independent second approval."
    );

    // Exact retry replays 200 OK; different requestId for same feedback is refused with 409.
    let (status, replayed) = post(
        &app,
        &format!("/api/audit-engagements/{eng_id}/feedback/{exception_id}/nonconformity"),
        &priya,
        body,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{replayed}");
    assert_eq!(replayed["nonconformity"]["id"], nc["id"]);

    let (status, duplicate) = post(
        &app,
        &format!("/api/audit-engagements/{eng_id}/feedback/{exception_id}/nonconformity"),
        &priya,
        json!({
            "workspaceId": workspace,
            "memberId": "priya",
            "requestId": "nc-from-exception-dup",
            "severity": "high",
            "ownerMemberId": "priya"
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{duplicate}");
    assert_eq!(duplicate["error"], "nonconformity_already_exists");

    // List filter ?auditEngagementId= returns the linked nonconformity with its auditFeedbackId.
    let (status, listed) = get(
        &app,
        &format!("/api/nonconformities?auditEngagementId={eng_id}"),
        &priya,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{listed}");
    let rows = listed["nonconformities"].as_array().unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0]["id"], nc["id"]);
    assert_eq!(rows[0]["auditFeedbackId"], exception_id);

    // Direct /api/remediations creation with sourceKind=nonconformity is refused (409).
    let (status, direct_rem) = post(
        &app,
        "/api/remediations",
        &priya,
        json!({
            "workspaceId": workspace,
            "memberId": "priya",
            "requestId": "rem-direct-nc",
            "sourceKind": "nonconformity",
            "sourceId": nc["id"],
            "ownerMemberId": "priya",
            "severity": "high"
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{direct_rem}");
}

fn all_work_items(work: &Value) -> Vec<&Value> {
    ["overdue", "dueSoon", "upcoming", "waiting", "noDate"]
        .into_iter()
        .flat_map(|group| {
            work["groups"][group]["items"]
                .as_array()
                .into_iter()
                .flatten()
        })
        .collect()
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn control_owner_and_contributor_own_corrective_actions_and_missing_owners_route_cleanly() {
    let pool = pool().await;
    let app = signed_app(&pool);
    let workspace = access::random_token().unwrap();
    let mgr = sign_in_as(
        &pool,
        &app,
        &workspace,
        "mgr",
        Role::Operator,
        &[Preset::ComplianceManager],
    )
    .await;
    let owner = sign_in_as(
        &pool,
        &app,
        &workspace,
        "owner",
        Role::Operator,
        &[Preset::ControlOwner],
    )
    .await;
    let contrib = sign_in_as(
        &pool,
        &app,
        &workspace,
        "contrib",
        Role::Operator,
        &[Preset::Contributor],
    )
    .await;
    let admin = sign_in_as(
        &pool,
        &app,
        &workspace,
        "admin",
        Role::Operator,
        &[Preset::Administrator],
    )
    .await;
    let tester = sign_in_as(&pool, &app, &workspace, "tester", Role::Tester, &[]).await;
    let participant = sign_in_as(&pool, &app, &workspace, "part", Role::Participant, &[]).await;
    let today = today(&pool).await;
    let default_due = days_ahead(today, 30);

    // ComplianceManager creates 3 open nonconformities owned by ControlOwner, Contributor, and self.
    let mut created_ids = Vec::new();
    for (req, title, desc, assigned_owner) in [
        (
            "own-nc-owner",
            "Owner NC",
            "Owned by control owner.",
            "owner",
        ),
        (
            "own-nc-contrib",
            "Contributor NC",
            "Owned by contributor.",
            "contrib",
        ),
        (
            "own-nc-mgr",
            "Manager NC",
            "Owned by compliance manager.",
            "mgr",
        ),
    ] {
        let (status, body) = post(
            &app,
            "/api/nonconformities",
            &mgr,
            json!({
                "workspaceId": workspace,
                "memberId": "mgr",
                "requestId": req,
                "sourceKind": "incident",
                "title": title,
                "description": desc,
                "severity": "high",
                "ownerMemberId": assigned_owner,
                "discoveredOn": today
            }),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{body}");
        created_ids.push(body["nonconformity"]["id"].as_str().unwrap().to_owned());
    }
    let nc_owner = created_ids[0].clone();
    let nc_contrib = created_ids[1].clone();
    let nc_mgr = created_ids[2].clone();

    // ControlOwner sees only their own corrective action in /api/my-work and /api/nonconformities.
    let (status, owner_work) = get(&app, "/api/my-work", &owner).await;
    assert_eq!(status, StatusCode::OK, "{owner_work}");
    let owner_items = all_work_items(&owner_work);
    assert!(
        owner_items
            .iter()
            .any(|item| item["kind"] == "corrective_action" && item["id"] == nc_owner),
        "{owner_work}"
    );
    assert!(
        !owner_items
            .iter()
            .any(|item| item["id"] == nc_contrib || item["id"] == nc_mgr),
        "{owner_work}"
    );

    let (status, owner_list) = get(&app, "/api/nonconformities", &owner).await;
    assert_eq!(status, StatusCode::OK, "{owner_list}");
    assert_eq!(owner_list["total"], 1, "{owner_list}");
    let owner_rows = owner_list["nonconformities"].as_array().unwrap();
    assert_eq!(owner_rows.len(), 1, "{owner_list}");
    assert_eq!(owner_rows[0]["id"], nc_owner, "{owner_list}");

    let (status, owner_detail) =
        get(&app, &format!("/api/nonconformities/{nc_owner}"), &owner).await;
    assert_eq!(status, StatusCode::OK, "{owner_detail}");
    assert_eq!(owner_detail["nonconformity"]["id"], nc_owner);

    let (status, owner_revs) = get(
        &app,
        &format!("/api/nonconformities/{nc_owner}/revisions"),
        &owner,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{owner_revs}");
    assert_eq!(owner_revs["revisions"].as_array().unwrap().len(), 1);

    // Other NCs answer 404 byte-identical to missing ID 999999 for ControlOwner.
    let (missing_status, missing_bytes, _) = raw_call(
        &app,
        Method::GET,
        "/api/nonconformities/999999",
        Some(&owner),
        None,
    )
    .await;
    assert_eq!(missing_status, StatusCode::NOT_FOUND);
    for other_id in [&nc_contrib, &nc_mgr] {
        let path = format!("/api/nonconformities/{other_id}");
        let (status, bytes, _) = raw_call(&app, Method::GET, &path, Some(&owner), None).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{path}");
        assert_eq!(bytes, missing_bytes, "{path} vs missing");
    }

    // ControlOwner can update remediation details and status to action_completed on their own NC.
    let (status, owner_updated) = post(
        &app,
        &format!("/api/nonconformities/{nc_owner}/revisions"),
        &owner,
        json!({
            "expectedRevision": 1,
            "workspaceId": workspace,
            "memberId": "owner",
            "requestId": "owner-nc-rev2",
            "title": "Owner NC",
            "description": "Owned by control owner.",
            "correction": "Revoked stale admin session.",
            "rootCause": "Automated offboarding webhook missed secondary IdP.",
            "correctiveAction": "Connected secondary IdP to offboarding pipeline.",
            "ownerMemberId": "owner",
            "dueOn": default_due,
            "controlId": null,
            "status": "action_completed"
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{owner_updated}");
    let (status, owner_readback) =
        get(&app, &format!("/api/nonconformities/{nc_owner}"), &owner).await;
    assert_eq!(status, StatusCode::OK, "{owner_readback}");
    assert_eq!(owner_readback["nonconformity"]["revision"], 2);
    assert_eq!(
        owner_readback["nonconformity"]["correction"],
        "Revoked stale admin session."
    );
    assert_eq!(
        owner_readback["nonconformity"]["rootCause"],
        "Automated offboarding webhook missed secondary IdP."
    );
    assert_eq!(
        owner_readback["nonconformity"]["correctiveAction"],
        "Connected secondary IdP to offboarding pipeline."
    );
    assert_eq!(
        owner_readback["nonconformity"]["status"],
        "action_completed"
    );

    // ControlOwner attempting to change ownerMemberId or dueOn gets 403 role_not_allowed.
    let (status, bad_owner_change) = post(
        &app,
        &format!("/api/nonconformities/{nc_owner}/revisions"),
        &owner,
        json!({
            "expectedRevision": 2,
            "workspaceId": workspace,
            "memberId": "owner",
            "requestId": "owner-nc-reassign-refused",
            "title": "Owner NC",
            "description": "Owned by control owner.",
            "correction": "Revoked stale admin session.",
            "rootCause": "Automated offboarding webhook missed secondary IdP.",
            "correctiveAction": "Connected secondary IdP to offboarding pipeline.",
            "ownerMemberId": "mgr",
            "dueOn": default_due,
            "controlId": null,
            "status": "action_completed"
        }),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{bad_owner_change}");
    assert_eq!(bad_owner_change["error"], "role_not_allowed");

    let (status, bad_due_change) = post(
        &app,
        &format!("/api/nonconformities/{nc_owner}/revisions"),
        &owner,
        json!({
            "expectedRevision": 2,
            "workspaceId": workspace,
            "memberId": "owner",
            "requestId": "owner-nc-due-refused",
            "title": "Owner NC",
            "description": "Owned by control owner.",
            "correction": "Revoked stale admin session.",
            "rootCause": "Automated offboarding webhook missed secondary IdP.",
            "correctiveAction": "Connected secondary IdP to offboarding pipeline.",
            "ownerMemberId": "owner",
            "dueOn": days_ahead(today, 45),
            "dueReason": "Attempting unauthorized due date extension.",
            "controlId": null,
            "status": "action_completed"
        }),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{bad_due_change}");
    assert_eq!(bad_due_change["error"], "role_not_allowed");

    let (status, owner_unchanged) =
        get(&app, &format!("/api/nonconformities/{nc_owner}"), &owner).await;
    assert_eq!(status, StatusCode::OK, "{owner_unchanged}");
    assert_eq!(owner_unchanged["nonconformity"]["revision"], 2);
    assert_eq!(owner_unchanged["nonconformity"]["ownerMemberId"], "owner");
    assert_eq!(
        owner_unchanged["nonconformity"]["dueOn"],
        json!(default_due)
    );

    // ControlOwner revising someone else's NC returns 404; recording effectiveness review returns 403.
    let (status, owner_other_revise) = post(
        &app,
        &format!("/api/nonconformities/{nc_contrib}/revisions"),
        &owner,
        json!({
            "expectedRevision": 1,
            "workspaceId": workspace,
            "memberId": "owner",
            "requestId": "owner-revise-contrib",
            "title": "Contributor NC",
            "description": "Owned by contributor.",
            "correctiveAction": "Unauthorized edit",
            "ownerMemberId": "contrib",
            "dueOn": default_due,
            "controlId": null,
            "status": "action_completed"
        }),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{owner_other_revise}");

    let (status, owner_eff) = post(
        &app,
        &format!("/api/nonconformities/{nc_owner}/effectiveness-reviews"),
        &owner,
        json!({
            "workspaceId": workspace,
            "memberId": "owner",
            "requestId": "owner-eff-refused",
            "reviewedOn": today,
            "outcome": "effective",
            "notes": "Control owner cannot record effectiveness reviews."
        }),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{owner_eff}");
    assert_eq!(owner_eff["error"], "role_not_allowed");

    // Contributor sees only nc_contrib in /api/my-work and /api/nonconformities.
    let (status, contrib_work) = get(&app, "/api/my-work", &contrib).await;
    assert_eq!(status, StatusCode::OK, "{contrib_work}");
    let contrib_items = all_work_items(&contrib_work);
    assert!(
        contrib_items
            .iter()
            .any(|item| item["kind"] == "corrective_action" && item["id"] == nc_contrib),
        "{contrib_work}"
    );
    assert!(
        !contrib_items
            .iter()
            .any(|item| item["id"] == nc_owner || item["id"] == nc_mgr),
        "{contrib_work}"
    );

    let (status, contrib_list) = get(&app, "/api/nonconformities", &contrib).await;
    assert_eq!(status, StatusCode::OK, "{contrib_list}");
    assert_eq!(contrib_list["total"], 1, "{contrib_list}");
    let contrib_rows = contrib_list["nonconformities"].as_array().unwrap();
    assert_eq!(contrib_rows.len(), 1, "{contrib_list}");
    assert_eq!(contrib_rows[0]["id"], nc_contrib, "{contrib_list}");

    let (status, contrib_detail) = get(
        &app,
        &format!("/api/nonconformities/{nc_contrib}"),
        &contrib,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{contrib_detail}");
    let (status, _) = get(&app, &format!("/api/nonconformities/{nc_owner}"), &contrib).await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    // Contributor can update correctiveAction and status to action_completed on nc_contrib.
    let (status, contrib_updated) = post(
        &app,
        &format!("/api/nonconformities/{nc_contrib}/revisions"),
        &contrib,
        json!({
            "expectedRevision": 1,
            "workspaceId": workspace,
            "memberId": "contrib",
            "requestId": "contrib-nc-rev2",
            "title": "Contributor NC",
            "description": "Owned by contributor.",
            "correctiveAction": "Rotated exposed service key and added secret scan.",
            "ownerMemberId": "contrib",
            "dueOn": default_due,
            "controlId": null,
            "status": "action_completed"
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{contrib_updated}");
    let (status, contrib_readback) = get(
        &app,
        &format!("/api/nonconformities/{nc_contrib}"),
        &contrib,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{contrib_readback}");
    assert_eq!(contrib_readback["nonconformity"]["revision"], 2);
    assert_eq!(
        contrib_readback["nonconformity"]["correctiveAction"],
        "Rotated exposed service key and added secret scan."
    );
    assert_eq!(
        contrib_readback["nonconformity"]["status"],
        "action_completed"
    );

    // Contributor attempting to change ownerMemberId or dueOn gets 403 role_not_allowed.
    let (status, contrib_bad_owner) = post(
        &app,
        &format!("/api/nonconformities/{nc_contrib}/revisions"),
        &contrib,
        json!({
            "expectedRevision": 2,
            "workspaceId": workspace,
            "memberId": "contrib",
            "requestId": "contrib-nc-reassign-refused",
            "title": "Contributor NC",
            "description": "Owned by contributor.",
            "correctiveAction": "Rotated exposed service key and added secret scan.",
            "ownerMemberId": "mgr",
            "dueOn": default_due,
            "controlId": null,
            "status": "action_completed"
        }),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{contrib_bad_owner}");
    assert_eq!(contrib_bad_owner["error"], "role_not_allowed");

    let (status, contrib_bad_due) = post(
        &app,
        &format!("/api/nonconformities/{nc_contrib}/revisions"),
        &contrib,
        json!({
            "expectedRevision": 2,
            "workspaceId": workspace,
            "memberId": "contrib",
            "requestId": "contrib-nc-due-refused",
            "title": "Contributor NC",
            "description": "Owned by contributor.",
            "correctiveAction": "Rotated exposed service key and added secret scan.",
            "ownerMemberId": "contrib",
            "dueOn": days_ahead(today, 45),
            "dueReason": "Unauthorized due date change.",
            "controlId": null,
            "status": "action_completed"
        }),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{contrib_bad_due}");
    assert_eq!(contrib_bad_due["error"], "role_not_allowed");

    let (status, contrib_unchanged) = get(
        &app,
        &format!("/api/nonconformities/{nc_contrib}"),
        &contrib,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{contrib_unchanged}");
    assert_eq!(contrib_unchanged["nonconformity"]["revision"], 2);
    assert_eq!(
        contrib_unchanged["nonconformity"]["ownerMemberId"],
        "contrib"
    );
    assert_eq!(
        contrib_unchanged["nonconformity"]["dueOn"],
        json!(default_due)
    );

    // Administrator, Tester, and Participant are refused /api/nonconformities and see no corrective actions.
    let forbidden = (
        StatusCode::FORBIDDEN,
        json!({ "error": "role_not_allowed" }),
    );
    for (label, cookie) in [
        ("administrator", &admin),
        ("tester", &tester),
        ("participant", &participant),
    ] {
        assert_eq!(
            get(&app, "/api/nonconformities", cookie).await,
            forbidden,
            "{label}"
        );
        let (status, work) = get(&app, "/api/my-work", cookie).await;
        assert_eq!(status, StatusCode::OK, "{label}: {work}");
        assert!(
            !all_work_items(&work)
                .iter()
                .any(|item| item["kind"] == "corrective_action"),
            "{label}: {work}"
        );
    }

    // Remove Contributor's assignment eligibility (demote to Administrator preset, as missing_owners tests do).
    sqlx::query(
        "UPDATE workspace_members SET presets = $3 WHERE workspace_id = $1 AND member_id = $2",
    )
    .bind(&workspace)
    .bind("contrib")
    .bind(&[Preset::Administrator][..])
    .execute(&pool)
    .await
    .unwrap();

    // ComplianceManager sees nc_contrib as corrective_action with primaryAction == assign_owner and ZERO remediation_task rows.
    let (status, mgr_work) = get(&app, "/api/my-work", &mgr).await;
    assert_eq!(status, StatusCode::OK, "{mgr_work}");
    let mgr_items = all_work_items(&mgr_work);
    let nc_contrib_rows: Vec<_> = mgr_items
        .iter()
        .copied()
        .filter(|item| item["kind"] == "corrective_action" && item["id"] == nc_contrib)
        .collect();
    assert_eq!(nc_contrib_rows.len(), 1, "{mgr_work}");
    assert_eq!(
        nc_contrib_rows[0]["primaryAction"], "assign_owner",
        "{mgr_work}"
    );
    assert!(
        !mgr_items
            .iter()
            .any(|item| item["kind"] == "remediation_task"),
        "{mgr_work}"
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn nonconformity_due_date_rule_matches_across_prior_day_exception_and_revision() {
    let pool = pool().await;
    let app = signed_app(&pool);
    let workspace = access::random_token().unwrap();
    let priya = sign_in_as(&pool, &app, &workspace, "priya", Role::Operator, &[]).await;
    let ines = sign_in_as(&pool, &app, &workspace, "ines", Role::Reviewer, &[]).await;
    let today = today(&pool).await;

    sqlx::query(
        "INSERT INTO checks (workspace_id, id, title, description, repository, checked_at, status, rule)
         VALUES ($1, 'chk-due-fail', 'Production change approval', 'Synthetic check', 'northwind/api',
                 statement_timestamp(), 'failed'::check_status, 'rule')",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();

    let (_, fail_rev) = get(&app, "/api/checks/chk-due-fail/review", &priya).await;
    let fail_sel = json!({
        "kind": "check",
        "checkId": "chk-due-fail",
        "evidenceRevisionDigest": fail_rev["evidenceRevisionDigest"]
    });

    let (status, eng) = post(
        &app,
        "/api/audit-engagements",
        &priya,
        json!({
            "workspaceId": workspace,
            "memberId": "priya",
            "requestId": "eng-due-1",
            "title": "Prior-Day Exception Audit",
            "reviewerMemberId": "ines",
            "periodFrom": days_ago(today, 10),
            "periodUntil": days_ahead(today, 1),
            "accessStartsOn": today,
            "accessEndsOn": days_ahead(today, 30),
            "selections": [&fail_sel]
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

    let (status, exception_fb) = post(
        &app,
        &format!("/api/audit-engagements/{eng_id}/feedback"),
        &ines,
        json!({
            "workspaceId": workspace,
            "memberId": "ines",
            "requestId": "fb-due-exception",
            "action": "disposition",
            "selection": &fail_sel,
            "disposition": "exception_noted",
            "rationale": "Production release merged without secondary approval."
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{exception_fb}");
    let exception_id = exception_fb["id"].as_str().unwrap().to_owned();
    let exception_id_num: i64 = exception_id.parse().unwrap();

    // Explicitly backdate audit_engagement_feedback.recorded_at by 4 days.
    let recorded_date: NaiveDate = sqlx::query_scalar(
        "UPDATE audit_engagement_feedback
         SET recorded_at = recorded_at - interval '4 days'
         WHERE workspace_id = $1 AND engagement_id = $2 AND id = $3
         RETURNING (recorded_at AT TIME ZONE 'UTC')::date",
    )
    .bind(&workspace)
    .bind(&eng_id)
    .bind(exception_id_num)
    .fetch_one(&pool)
    .await
    .unwrap();
    let expected_default_due = days_ahead(recorded_date, 30);
    let today_plus_30 = days_ahead(today, 30);
    assert_ne!(today_plus_30, expected_default_due);

    // Passing today + 30 without dueReason MUST fail with 400 due_reason_required.
    let (status, bad_default) = post(
        &app,
        &format!("/api/audit-engagements/{eng_id}/feedback/{exception_id}/nonconformity"),
        &priya,
        json!({
            "workspaceId": workspace,
            "memberId": "priya",
            "requestId": "nc-due-bad-today30",
            "severity": "high",
            "ownerMemberId": "priya",
            "dueOn": today_plus_30
        }),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{bad_default}");
    assert_eq!(bad_default["error"], "due_reason_required");

    // Passing dueOn: null succeeds (201) with discoveredOn == recorded_date and defaultDueOn == dueOn == recorded_date + 30.
    let (status, created) = post(
        &app,
        &format!("/api/audit-engagements/{eng_id}/feedback/{exception_id}/nonconformity"),
        &priya,
        json!({
            "workspaceId": workspace,
            "memberId": "priya",
            "requestId": "nc-due-default",
            "severity": "high",
            "ownerMemberId": "priya",
            "dueOn": null
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let nc = &created["nonconformity"];
    let nc_id = nc["id"].as_str().unwrap().to_owned();
    let nc_title = nc["title"].as_str().unwrap().to_owned();
    let nc_desc = nc["description"].as_str().unwrap().to_owned();
    assert_eq!(nc["discoveredOn"], json!(recorded_date));
    assert_eq!(nc["defaultDueOn"], json!(expected_default_due));
    assert_eq!(nc["dueOn"], json!(expected_default_due));
    assert!(nc["dueReason"].is_null());

    // Revising dueOn to recorded_date + 45 without dueReason fails with 400 due_reason_required.
    let extended_due = days_ahead(recorded_date, 45);
    let (status, missing_reason) = post(
        &app,
        &format!("/api/nonconformities/{nc_id}/revisions"),
        &priya,
        json!({
            "expectedRevision": 1,
            "workspaceId": workspace,
            "memberId": "priya",
            "requestId": "nc-due-rev-no-reason",
            "title": &nc_title,
            "description": &nc_desc,
            "ownerMemberId": "priya",
            "dueOn": extended_due,
            "dueReason": null,
            "status": "open"
        }),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{missing_reason}");
    assert_eq!(missing_reason["error"], "due_reason_required");

    let (status, after_refusal) = get(&app, &format!("/api/nonconformities/{nc_id}"), &priya).await;
    assert_eq!(status, StatusCode::OK, "{after_refusal}");
    assert_eq!(after_refusal["nonconformity"]["revision"], 1);
    assert_eq!(
        after_refusal["nonconformity"]["dueOn"],
        json!(expected_default_due)
    );
    assert!(after_refusal["nonconformity"]["dueReason"].is_null());

    // Supplying dueReason succeeds and persists.
    let (status, extended) = post(
        &app,
        &format!("/api/nonconformities/{nc_id}/revisions"),
        &priya,
        json!({
            "expectedRevision": 1,
            "workspaceId": workspace,
            "memberId": "priya",
            "requestId": "nc-due-rev-with-reason",
            "title": &nc_title,
            "description": &nc_desc,
            "ownerMemberId": "priya",
            "dueOn": extended_due,
            "dueReason": "Vendor change freeze requires 45-day window.",
            "status": "open"
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{extended}");
    assert_eq!(extended["nonconformity"]["revision"], 2);
    assert_eq!(extended["nonconformity"]["dueOn"], json!(extended_due));
    assert_eq!(
        extended["nonconformity"]["dueReason"],
        "Vendor change freeze requires 45-day window."
    );

    let (status, extended_readback) =
        get(&app, &format!("/api/nonconformities/{nc_id}"), &priya).await;
    assert_eq!(status, StatusCode::OK, "{extended_readback}");
    assert_eq!(
        extended_readback["nonconformity"]["dueOn"],
        json!(extended_due)
    );
    assert_eq!(
        extended_readback["nonconformity"]["dueReason"],
        "Vendor change freeze requires 45-day window."
    );

    // Revising back to defaultDueOn with dueReason: null succeeds and clears dueReason.
    let (status, restored) = post(
        &app,
        &format!("/api/nonconformities/{nc_id}/revisions"),
        &priya,
        json!({
            "expectedRevision": 2,
            "workspaceId": workspace,
            "memberId": "priya",
            "requestId": "nc-due-rev-restore-default",
            "title": &nc_title,
            "description": &nc_desc,
            "ownerMemberId": "priya",
            "dueOn": expected_default_due,
            "dueReason": null,
            "status": "open"
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{restored}");
    assert_eq!(restored["nonconformity"]["revision"], 3);
    assert_eq!(
        restored["nonconformity"]["dueOn"],
        json!(expected_default_due)
    );
    assert!(restored["nonconformity"]["dueReason"].is_null());

    let (status, restored_readback) =
        get(&app, &format!("/api/nonconformities/{nc_id}"), &priya).await;
    assert_eq!(status, StatusCode::OK, "{restored_readback}");
    assert_eq!(
        restored_readback["nonconformity"]["dueOn"],
        json!(expected_default_due)
    );
    assert!(restored_readback["nonconformity"]["dueReason"].is_null());
}
