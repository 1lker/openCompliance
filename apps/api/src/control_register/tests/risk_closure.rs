use axum::http::Method;

use super::*;

const RISKS: &str = "/api/program/risks";

async fn call_method(
    app: &Router,
    method: Method,
    path: &str,
    cookie: Option<&str>,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let mut builder = Request::builder().method(method).uri(path);
    if body.is_some() {
        builder = builder
            .header(header::ORIGIN, ORIGIN)
            .header(header::CONTENT_TYPE, "application/json");
    }
    if let Some(cookie) = cookie {
        builder = builder.header(header::COOKIE, cookie);
    }
    let response = app
        .clone()
        .oneshot(
            builder
                .body(body.map_or_else(Body::empty, |value| Body::from(value.to_string())))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
    let status = response.status();
    let bytes = to_bytes(response.into_body(), usize::MAX).await.unwrap();
    (status, serde_json::from_slice(&bytes).unwrap())
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn risk_closure_reopen_blocks_mutations_and_records_history() {
    let pool = crate::test_support::connect_and_migrate_env(
        "OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL",
    )
    .await;
    let workspace = access::random_token().unwrap();
    let foreign_workspace = access::random_token().unwrap();
    let app = crate::app(
        AppState {
            pool: pool.clone(),
            evidence_store: None,
            access: AccessPolicy::new(ORIGIN, false, false).unwrap(),
            oidc: None,
            github: None,
        },
        Path::new("unused"),
    );
    let operator = sign_in(&pool, &app, &workspace, "operator", Role::Operator).await;
    let owner = sign_in(&pool, &app, &workspace, "owner", Role::Operator).await;
    let approver = sign_in(&pool, &app, &workspace, "approver", Role::Operator).await;
    let reviewer = sign_in(&pool, &app, &workspace, "reviewer", Role::Reviewer).await;
    let contributor = sign_in(&pool, &app, &workspace, "contributor", Role::Operator).await;
    sqlx::query(
        "UPDATE workspace_members SET presets = ARRAY['control_owner','contributor']::member_preset[]
         WHERE workspace_id = $1 AND member_id = 'contributor'",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();
    let foreign = sign_in(&pool, &app, &foreign_workspace, "operator", Role::Operator).await;

    // Seed two controls so we can attach one before closure and attempt another while closed.
    let (status, c1) = call(
        &app,
        CONTROLS,
        Some(&operator),
        Some(json!({
            "workspaceId": workspace, "memberId": "operator", "requestId": "ctrl-1",
            "title": "Encrypt laptops", "objective": "Full-disk encryption.",
            "scope": "Laptops", "ownerMemberId": "operator", "applicability": "applicable",
            "nextReviewOn": "2027-06-01"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{c1}");
    let c1_id = c1["control"]["id"].as_str().unwrap();

    let (status, c2) = call(
        &app,
        CONTROLS,
        Some(&operator),
        Some(json!({
            "workspaceId": workspace, "memberId": "operator", "requestId": "ctrl-2",
            "title": "MDM lock", "objective": "Remote wipe.",
            "scope": "Laptops", "ownerMemberId": "operator", "applicability": "applicable",
            "nextReviewOn": "2027-06-01"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{c2}");
    let c2_id = c2["control"]["id"].as_str().unwrap();

    // Create an open risk with treatment = accept, attach c1, create an overdue treatment item,
    // and propose an acceptance so it appears in My work and ISMS readiness.
    let (status, created) = call(
        &app,
        RISKS,
        Some(&operator),
        Some(json!({
            "workspaceId": workspace, "memberId": "operator", "requestId": "risk-1",
            "title": "Legacy staging VPN", "riskStatement": "Static shared keys on staging VPN.",
            "ownerMemberId": "owner", "likelihood": "medium", "impact": "high",
            "treatment": { "strategy": "accept", "rationale": "Scheduled for decommissioning." }
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let risk_id = created["risk"]["id"].as_str().unwrap();
    assert!(created["risk"]["closure"].is_null());
    assert_eq!(created["risk"]["treatmentControlCount"], 0);

    let (status, linked) = call(
        &app,
        &format!("{RISKS}/{risk_id}/treatment-controls"),
        Some(&operator),
        Some(json!({
            "workspaceId": workspace, "memberId": "operator",
            "expectedRiskRevision": 1, "controlId": c1_id, "controlRevision": 1
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{linked}");
    let link_id = linked["link"]["id"].as_str().unwrap();

    let (status, item_resp) = call(
        &app,
        &format!("{RISKS}/{risk_id}/treatment-items"),
        Some(&operator),
        Some(json!({
            "workspaceId": workspace, "memberId": "operator", "requestId": "item-1",
            "title": "Decommission VPN", "description": "Migrate users to SSO.",
            "ownerMemberId": "owner", "dueOn": "2020-01-15", "status": "open", "controlId": c1_id
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{item_resp}");
    let item_id = item_resp["item"]["id"].as_str().unwrap();

    let (status, proposed) = call(
        &app,
        &format!("{RISKS}/{risk_id}/acceptances"),
        Some(&operator),
        Some(json!({
            "workspaceId": workspace, "memberId": "operator", "requestId": "prop-1",
            "expectedRevision": 1, "reasonCode": "RESIDUAL_RISK_WITHIN_APPETITE",
            "reason": "Temporary exposure until SSO cutover.", "reviewOn": "2029-12-31"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{proposed}");
    let acceptance_id = proposed["risk"]["acceptance"]["id"].as_str().unwrap();

    // Confirm the open risk appears in My work (decision + owner acceptance) and ISMS readiness.
    let (status, my_work_open) = call(&app, "/api/my-work", Some(&approver), None).await;
    assert_eq!(status, StatusCode::OK, "{my_work_open}");
    let open_decisions: usize = my_work_open["groups"]
        .as_object()
        .unwrap()
        .values()
        .flat_map(|g| g["items"].as_array().unwrap())
        .filter(|i| i["kind"] == "risk_acceptance_decision" && i["id"] == risk_id)
        .count();
    assert_eq!(open_decisions, 1);

    let (status, isms_open) = call(&app, "/api/iso-27001/readiness", Some(&operator), None).await;
    assert_eq!(status, StatusCode::OK, "{isms_open}");
    assert_eq!(isms_open["riskSummary"]["totalRisks"], 1);
    assert_eq!(isms_open["riskSummary"]["acceptedWithoutApprovalCount"], 1);
    assert_eq!(isms_open["riskSummary"]["overdueTreatmentItemCount"], 1);

    let close_path = format!("{RISKS}/{risk_id}/close");
    let reopen_path = format!("{RISKS}/{risk_id}/reopen");

    // Reopen before closing -> 409 risk_not_closed.
    assert_eq!(
        call(
            &app,
            &reopen_path,
            Some(&operator),
            Some(json!({
                "workspaceId": workspace, "memberId": "operator",
                "requestId": "reopen-too-early", "expectedRevision": 1,
                "reason": "Not closed yet."
            }))
        )
        .await,
        (StatusCode::CONFLICT, json!({"error": "risk_not_closed"}))
    );

    // Role / scope / validation refusals on close.
    let close_body = json!({
        "workspaceId": workspace, "memberId": "operator",
        "requestId": "close-1", "expectedRevision": 1,
        "reason": "  Legacy staging VPN decommissioned; SSO is live.  "
    });
    for cookie in [&reviewer, &contributor] {
        assert_eq!(
            call(&app, &close_path, Some(cookie), Some(close_body.clone())).await,
            (StatusCode::FORBIDDEN, json!({"error": "role_not_allowed"}))
        );
    }
    assert_eq!(
        call(&app, &close_path, Some(&foreign), Some(close_body.clone())).await,
        (StatusCode::NOT_FOUND, json!({"error": "not_found"}))
    );
    assert_eq!(
        call(&app, &close_path, Some(&owner), Some(close_body.clone())).await,
        (
            StatusCode::FORBIDDEN,
            json!({"error": "session_binding_mismatch"})
        )
    );
    let mut blank_reason = close_body.clone();
    blank_reason["reason"] = json!("   ");
    assert_eq!(
        call(&app, &close_path, Some(&operator), Some(blank_reason)).await,
        (StatusCode::BAD_REQUEST, json!({"error": "reason_required"}))
    );
    let mut stale_rev = close_body.clone();
    stale_rev["expectedRevision"] = json!(2);
    assert_eq!(
        call(&app, &close_path, Some(&operator), Some(stale_rev)).await,
        (StatusCode::CONFLICT, json!({"error": "revision_changed"}))
    );

    // Close succeeds and preserves revision & counts.
    let (status, closed) = call(&app, &close_path, Some(&operator), Some(close_body.clone())).await;
    assert_eq!(status, StatusCode::OK, "{closed}");
    assert_eq!(closed["risk"]["revision"], 1);
    assert_eq!(closed["risk"]["treatmentControlCount"], 1);
    assert!(closed["risk"].get("status").is_none());
    assert_eq!(
        closed["risk"]["closure"]["reason"],
        "Legacy staging VPN decommissioned; SSO is live."
    );
    assert_eq!(closed["risk"]["closure"]["closedByMemberId"], "operator");

    // Exact replay -> 200 OK; reused requestId with different reason -> 409 request_id_reused.
    assert_eq!(
        call(&app, &close_path, Some(&operator), Some(close_body.clone())).await,
        (StatusCode::OK, closed.clone())
    );
    let mut reused = close_body.clone();
    reused["reason"] = json!("Different reason");
    assert_eq!(
        call(&app, &close_path, Some(&operator), Some(reused)).await,
        (StatusCode::CONFLICT, json!({"error": "request_id_reused"}))
    );

    // Second close with new requestId -> 409 risk_already_closed.
    let mut second_close = close_body;
    second_close["requestId"] = json!("close-2");
    assert_eq!(
        call(&app, &close_path, Some(&operator), Some(second_close)).await,
        (
            StatusCode::CONFLICT,
            json!({"error": "risk_already_closed"})
        )
    );

    // Every mutation on the closed risk returns 409 risk_closed.
    let risk_closed = (StatusCode::CONFLICT, json!({"error": "risk_closed"}));
    assert_eq!(
        call(
            &app,
            &format!("{RISKS}/{risk_id}/revisions"),
            Some(&operator),
            Some(json!({
                "workspaceId": workspace, "memberId": "operator", "requestId": "rev-closed",
                "expectedRevision": 1, "title": "Edited", "riskStatement": "Edited.",
                "ownerMemberId": "owner"
            }))
        )
        .await,
        risk_closed
    );
    assert_eq!(
        call(
            &app,
            &format!("{RISKS}/{risk_id}/treatment-controls"),
            Some(&operator),
            Some(json!({
                "workspaceId": workspace, "memberId": "operator",
                "expectedRiskRevision": 1, "controlId": c2_id, "controlRevision": 1
            }))
        )
        .await,
        risk_closed
    );
    assert_eq!(
        call(
            &app,
            &format!("{RISKS}/{risk_id}/treatment-controls/{link_id}/unlink"),
            Some(&operator),
            Some(json!({
                "workspaceId": workspace, "memberId": "operator", "requestId": "unlink-closed"
            }))
        )
        .await,
        risk_closed
    );
    assert_eq!(
        call(
            &app,
            &format!("{RISKS}/{risk_id}/treatment-items"),
            Some(&operator),
            Some(json!({
                "workspaceId": workspace, "memberId": "operator", "requestId": "item-closed",
                "title": "Blocked item", "description": null, "ownerMemberId": "owner",
                "dueOn": "2027-01-01", "status": "open", "controlId": null
            }))
        )
        .await,
        risk_closed
    );
    assert_eq!(
        call_method(
            &app,
            Method::PUT,
            &format!("{RISKS}/{risk_id}/treatment-items/{item_id}"),
            Some(&operator),
            Some(json!({
                "workspaceId": workspace, "memberId": "operator", "expectedRevision": 1,
                "title": "Blocked edit", "description": null, "ownerMemberId": "owner",
                "dueOn": "2027-01-01", "status": "in_progress", "controlId": c1_id
            }))
        )
        .await,
        risk_closed
    );
    assert_eq!(
        call(
            &app,
            &format!("{RISKS}/{risk_id}/treatment-items/{item_id}/cancel"),
            Some(&operator),
            Some(json!({
                "workspaceId": workspace, "memberId": "operator", "requestId": "cancel-closed"
            }))
        )
        .await,
        risk_closed
    );
    assert_eq!(
        call(
            &app,
            &format!("{RISKS}/{risk_id}/acceptances"),
            Some(&operator),
            Some(json!({
                "workspaceId": workspace, "memberId": "operator", "requestId": "prop-closed",
                "expectedRevision": 1, "reasonCode": "RESIDUAL_RISK_WITHIN_APPETITE",
                "reason": "Blocked.", "reviewOn": "2029-12-31"
            }))
        )
        .await,
        risk_closed
    );
    assert_eq!(
        call(
            &app,
            &format!("{RISKS}/{risk_id}/acceptances/{acceptance_id}/decision"),
            Some(&approver),
            Some(json!({
                "workspaceId": workspace, "memberId": "approver", "requestId": "dec-closed",
                "decision": "approved", "reason": "Blocked.", "singleOperator": false
            }))
        )
        .await,
        risk_closed
    );
    assert_eq!(
        call(
            &app,
            &format!("{RISKS}/{risk_id}/acceptances/{acceptance_id}/withdraw"),
            Some(&operator),
            Some(json!({
                "workspaceId": workspace, "memberId": "operator", "requestId": "withdraw-closed"
            }))
        )
        .await,
        risk_closed
    );
    assert_eq!(
        call(
            &app,
            &format!("{RISKS}/{risk_id}/owner-acceptance"),
            Some(&owner),
            Some(json!({
                "workspaceId": workspace, "memberId": "owner",
                "requestId": "owner-acc-closed", "expectedRevision": 1
            }))
        )
        .await,
        risk_closed
    );

    // Bulk owner reassign skips closed risk with reason "closed".
    let (status, bulk) = call(
        &app,
        &format!("{RISKS}/reassign-owner"),
        Some(&operator),
        Some(json!({
            "workspaceId": workspace, "memberId": "operator", "requestId": "bulk-closed",
            "riskIds": [risk_id], "ownerMemberId": "operator"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{bulk}");
    assert_eq!(bulk["updated"], json!([]));
    assert_eq!(
        bulk["skipped"],
        json!([{"id": risk_id, "reason": "closed"}])
    );

    // Closed risk drops out of My work and ISMS readiness.
    let (status, my_work_closed) = call(&app, "/api/my-work", Some(&approver), None).await;
    assert_eq!(status, StatusCode::OK, "{my_work_closed}");
    let closed_decisions: usize = my_work_closed["groups"]
        .as_object()
        .unwrap()
        .values()
        .flat_map(|g| g["items"].as_array().unwrap())
        .filter(|i| i["kind"] == "risk_acceptance_decision" && i["id"] == risk_id)
        .count();
    assert_eq!(closed_decisions, 0);

    let (status, isms_closed) = call(&app, "/api/iso-27001/readiness", Some(&operator), None).await;
    assert_eq!(status, StatusCode::OK, "{isms_closed}");
    assert_eq!(isms_closed["riskSummary"]["totalRisks"], 0);
    assert_eq!(
        isms_closed["riskSummary"]["acceptedWithoutApprovalCount"],
        0
    );
    assert_eq!(isms_closed["riskSummary"]["overdueTreatmentItemCount"], 0);

    // Reopen with reason restores mutations and preserves history.
    let reopen_body = json!({
        "workspaceId": workspace, "memberId": "operator", "requestId": "reopen-1",
        "expectedRevision": 1, "reason": "Staging subnet still has a legacy jump host."
    });
    let (status, reopened) = call(
        &app,
        &reopen_path,
        Some(&operator),
        Some(reopen_body.clone()),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{reopened}");
    assert!(reopened["risk"]["closure"].is_null());

    // Exact replay of reopen -> 200 OK; second reopen -> 409 risk_not_closed.
    assert_eq!(
        call(&app, &reopen_path, Some(&operator), Some(reopen_body)).await,
        (StatusCode::OK, reopened)
    );
    assert_eq!(
        call(
            &app,
            &reopen_path,
            Some(&operator),
            Some(json!({
                "workspaceId": workspace, "memberId": "operator", "requestId": "reopen-2",
                "expectedRevision": 1, "reason": "Already open."
            }))
        )
        .await,
        (StatusCode::CONFLICT, json!({"error": "risk_not_closed"}))
    );

    // Reassessment succeeds once reopened.
    let (status, rev2) = call(
        &app,
        &format!("{RISKS}/{risk_id}/revisions"),
        Some(&operator),
        Some(json!({
            "workspaceId": workspace, "memberId": "operator", "requestId": "rev-after-reopen",
            "expectedRevision": 1, "title": "Legacy staging VPN",
            "riskStatement": "Jump host still uses static key.",
            "ownerMemberId": "owner", "likelihood": "low", "impact": "medium",
            "treatment": { "strategy": "mitigate", "rationale": "Retire jump host." }
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{rev2}");
    assert_eq!(rev2["risk"]["revision"], 2);

    // History returns both lifecycle events newest-first.
    let (status, history) = call(
        &app,
        &format!("{RISKS}/{risk_id}/revisions"),
        Some(&operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{history}");
    let events = history["lifecycleEvents"].as_array().unwrap();
    assert_eq!(events.len(), 2, "{history}");
    assert_eq!(events[0]["kind"], "reopened");
    assert_eq!(
        events[0]["reason"],
        "Staging subnet still has a legacy jump host."
    );
    assert_eq!(events[0]["riskRevision"], 1);
    assert_eq!(events[1]["kind"], "closed");
    assert_eq!(
        events[1]["reason"],
        "Legacy staging VPN decommissioned; SSO is live."
    );
    assert_eq!(events[1]["riskRevision"], 1);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn treatment_item_cancellation_and_register_filters_and_sort() {
    let pool = crate::test_support::connect_and_migrate_env(
        "OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL",
    )
    .await;
    let workspace = access::random_token().unwrap();
    let app = crate::app(
        AppState {
            pool: pool.clone(),
            evidence_store: None,
            access: AccessPolicy::new(ORIGIN, false, false).unwrap(),
            oidc: None,
            github: None,
        },
        Path::new("unused"),
    );
    let operator = sign_in(&pool, &app, &workspace, "operator", Role::Operator).await;
    let _owner_b = sign_in(&pool, &app, &workspace, "owner-b", Role::Operator).await;
    let contributor = sign_in(&pool, &app, &workspace, "contributor", Role::Operator).await;
    sqlx::query(
        "UPDATE workspace_members SET presets = ARRAY['control_owner','contributor']::member_preset[]
         WHERE workspace_id = $1 AND member_id = 'contributor'",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO workspace_member_profiles (workspace_id, member_id, display_name)
         VALUES ($1, 'operator', 'Priya Shah'), ($1, 'owner-b', 'Lena Fischer'), ($1, 'contributor', 'Sam Patel')",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();

    // Seed a control and attach/unlink it to verify treatmentControlCount.
    let (status, ctrl) = call(
        &app,
        CONTROLS,
        Some(&operator),
        Some(json!({
            "workspaceId": workspace, "memberId": "operator", "requestId": "ctrl-f",
            "title": "SSO enforcement", "objective": "Enforce SSO.",
            "scope": "Production", "ownerMemberId": "operator", "applicability": "applicable",
            "nextReviewOn": "2027-06-01"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{ctrl}");
    let ctrl_id = ctrl["control"]["id"].as_str().unwrap();

    // Create 4 distinct risks for filter, sort, cancel, and treatmentControlCount tests.
    let (status, r_high) = call(
        &app,
        RISKS,
        Some(&operator),
        Some(json!({
            "workspaceId": workspace, "memberId": "operator", "requestId": "r-high",
            "title": "Zebra critical outage", "riskStatement": "High impact failure.",
            "ownerMemberId": "operator", "likelihood": "high", "impact": "high",
            "treatment": { "strategy": "mitigate", "rationale": "Add failover." }
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{r_high}");
    let r_high_id = r_high["risk"]["id"].as_str().unwrap();

    let (status, r_med) = call(
        &app,
        RISKS,
        Some(&operator),
        Some(json!({
            "workspaceId": workspace, "memberId": "operator", "requestId": "r-med",
            "title": "Alpha vendor drift", "riskStatement": "No strategy recorded yet.",
            "ownerMemberId": "owner-b", "likelihood": "medium", "impact": "medium",
            "treatment": null
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{r_med}");
    let r_med_id = r_med["risk"]["id"].as_str().unwrap();

    let (status, r_low) = call(
        &app,
        RISKS,
        Some(&operator),
        Some(json!({
            "workspaceId": workspace, "memberId": "operator", "requestId": "r-low",
            "title": "Middle internal TLS", "riskStatement": "Accepted low risk.",
            "ownerMemberId": "contributor", "likelihood": "low", "impact": "low",
            "treatment": { "strategy": "accept", "rationale": "Isolated network." }
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{r_low}");
    let r_low_id = r_low["risk"]["id"].as_str().unwrap();

    let (status, r_unassessed) = call(
        &app,
        RISKS,
        Some(&operator),
        Some(json!({
            "workspaceId": workspace, "memberId": "operator", "requestId": "r-unassessed",
            "title": "Beta unassessed item", "riskStatement": "Needs triage.",
            "ownerMemberId": "operator"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{r_unassessed}");
    let r_unassessed_id = r_unassessed["risk"]["id"].as_str().unwrap();

    // Attach and unlink treatment control on r_med, verifying treatmentControlCount goes 0 -> 1 -> 0.
    let (status, link) = call(
        &app,
        &format!("{RISKS}/{r_med_id}/treatment-controls"),
        Some(&operator),
        Some(json!({
            "workspaceId": workspace, "memberId": "operator",
            "expectedRiskRevision": 1, "controlId": ctrl_id, "controlRevision": 1
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{link}");
    let link_id = link["link"]["id"].as_str().unwrap();

    let (_, read_linked) = call(&app, &format!("{RISKS}/{r_med_id}"), Some(&operator), None).await;
    assert_eq!(read_linked["risk"]["treatmentControlCount"], 1);

    let (status, unlinked) = call(
        &app,
        &format!("{RISKS}/{r_med_id}/treatment-controls/{link_id}/unlink"),
        Some(&operator),
        Some(json!({
            "workspaceId": workspace, "memberId": "operator", "requestId": "unlink-1"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{unlinked}");
    let (_, read_unlinked) =
        call(&app, &format!("{RISKS}/{r_med_id}"), Some(&operator), None).await;
    assert_eq!(read_unlinked["risk"]["treatmentControlCount"], 0);

    // Treatment item cancel lifecycle & counts exclusion.
    let (status, item1) = call(
        &app,
        &format!("{RISKS}/{r_high_id}/treatment-items"),
        Some(&operator),
        Some(json!({
            "workspaceId": workspace, "memberId": "operator", "requestId": "ti-1",
            "title": "Overdue task", "description": "Old action.",
            "ownerMemberId": "operator", "dueOn": "2020-02-01", "status": "open", "controlId": null
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{item1}");
    let item1_id = item1["item"]["id"].as_str().unwrap();
    assert_eq!(item1["item"]["overdue"], true);
    assert!(item1["item"]["cancelledAt"].is_null());

    let (status, item2) = call(
        &app,
        &format!("{RISKS}/{r_high_id}/treatment-items"),
        Some(&operator),
        Some(json!({
            "workspaceId": workspace, "memberId": "operator", "requestId": "ti-2",
            "title": "Active task", "description": null,
            "ownerMemberId": "operator", "dueOn": "2029-05-01", "status": "in_progress", "controlId": null
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{item2}");
    let item2_id = item2["item"]["id"].as_str().unwrap();

    let (_, before_cancel) =
        call(&app, &format!("{RISKS}/{r_high_id}"), Some(&operator), None).await;
    assert_eq!(before_cancel["risk"]["treatmentItemCounts"]["total"], 2);
    assert_eq!(before_cancel["risk"]["treatmentItemCounts"]["overdue"], 1);

    let cancel_body = json!({
        "workspaceId": workspace, "memberId": "operator", "requestId": "cancel-ti-1"
    });
    let cancel_path = format!("{RISKS}/{r_high_id}/treatment-items/{item1_id}/cancel");
    let (status, cancelled) = call(
        &app,
        &cancel_path,
        Some(&operator),
        Some(cancel_body.clone()),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{cancelled}");
    assert!(cancelled["item"]["cancelledAt"].is_string());
    assert_eq!(cancelled["item"]["cancelledByMemberId"], "operator");
    assert_eq!(cancelled["item"]["overdue"], false);

    // Replay succeeds; second cancel with different requestId -> item_already_cancelled;
    // reusing same requestId on item2 -> request_id_reused; PUT on cancelled item -> item_already_cancelled.
    assert_eq!(
        call(
            &app,
            &cancel_path,
            Some(&operator),
            Some(cancel_body.clone())
        )
        .await,
        (StatusCode::OK, cancelled)
    );
    assert_eq!(
        call(
            &app,
            &cancel_path,
            Some(&operator),
            Some(json!({
                "workspaceId": workspace, "memberId": "operator", "requestId": "cancel-ti-1-again"
            }))
        )
        .await,
        (
            StatusCode::CONFLICT,
            json!({"error": "item_already_cancelled"})
        )
    );
    assert_eq!(
        call(
            &app,
            &format!("{RISKS}/{r_high_id}/treatment-items/{item2_id}/cancel"),
            Some(&operator),
            Some(cancel_body)
        )
        .await,
        (StatusCode::CONFLICT, json!({"error": "request_id_reused"}))
    );
    assert_eq!(
        call_method(
            &app,
            Method::PUT,
            &format!("{RISKS}/{r_high_id}/treatment-items/{item1_id}"),
            Some(&operator),
            Some(json!({
                "workspaceId": workspace, "memberId": "operator", "expectedRevision": 1,
                "title": "Edit cancelled", "description": null, "ownerMemberId": "operator",
                "dueOn": "2029-05-01", "status": "completed", "controlId": null
            }))
        )
        .await,
        (
            StatusCode::CONFLICT,
            json!({"error": "item_already_cancelled"})
        )
    );

    let (_, after_cancel) =
        call(&app, &format!("{RISKS}/{r_high_id}"), Some(&operator), None).await;
    assert_eq!(after_cancel["risk"]["treatmentItemCounts"]["total"], 1);
    assert_eq!(after_cancel["risk"]["treatmentItemCounts"]["overdue"], 0);
    assert_eq!(after_cancel["risk"]["treatmentItemCounts"]["inProgress"], 1);

    // Snapshot excludes cancelled item.
    let (status, snap) = call(
        &app,
        &format!("{RISKS}/snapshots"),
        Some(&operator),
        Some(json!({
            "workspaceId": workspace, "memberId": "operator", "requestId": "snap-1",
            "title": "Q4 snapshot", "notes": null
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{snap}");
    let frozen_high = snap["snapshot"]["risks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["riskId"] == r_high_id)
        .unwrap();
    assert_eq!(frozen_high["treatmentItems"].as_array().unwrap().len(), 1);
    assert_eq!(frozen_high["treatmentItems"][0]["id"], item2_id);

    // Close r_unassessed so we can test open/closed status filters too.
    let (status, _) = call(
        &app,
        &format!("{RISKS}/{r_unassessed_id}/close"),
        Some(&operator),
        Some(json!({
            "workspaceId": workspace, "memberId": "operator", "requestId": "close-unassessed",
            "expectedRevision": 1, "reason": "Duplicate of another entry."
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // Filters: owner, treatment, status, rating.
    let ids = |page: &Value| -> Vec<String> {
        page["risks"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| r["id"].as_str().unwrap().to_owned())
            .collect()
    };

    let (_, by_owner) = call(
        &app,
        &format!("{RISKS}?owner=owner-b"),
        Some(&operator),
        None,
    )
    .await;
    assert_eq!(ids(&by_owner), vec![r_med_id]);

    let (_, by_not_set) = call(
        &app,
        &format!("{RISKS}?treatment=not_set"),
        Some(&operator),
        None,
    )
    .await;
    assert_eq!(ids(&by_not_set), vec![r_unassessed_id, r_med_id]);

    let (_, by_closed) = call(
        &app,
        &format!("{RISKS}?status=closed"),
        Some(&operator),
        None,
    )
    .await;
    assert_eq!(ids(&by_closed), vec![r_unassessed_id]);

    let (_, by_open) = call(&app, &format!("{RISKS}?status=open"), Some(&operator), None).await;
    assert_eq!(ids(&by_open), vec![r_low_id, r_med_id, r_high_id]);

    let (_, by_needs_acc) = call(
        &app,
        &format!("{RISKS}?status=needs_acceptance"),
        Some(&operator),
        None,
    )
    .await;
    assert_eq!(ids(&by_needs_acc), vec![r_low_id]);

    let (_, by_high) = call(&app, &format!("{RISKS}?rating=high"), Some(&operator), None).await;
    assert_eq!(ids(&by_high), vec![r_high_id]);

    let (_, by_unassessed) = call(
        &app,
        &format!("{RISKS}?rating=not_assessed"),
        Some(&operator),
        None,
    )
    .await;
    assert_eq!(ids(&by_unassessed), vec![r_unassessed_id]);

    // Sorts: title_asc, title_desc, rating_desc, rating_asc.
    let (_, title_asc) = call(
        &app,
        &format!("{RISKS}?sort=title_asc"),
        Some(&operator),
        None,
    )
    .await;
    assert_eq!(
        ids(&title_asc),
        vec![r_med_id, r_unassessed_id, r_low_id, r_high_id]
    );
    assert_eq!(title_asc["hasMore"], false);
    assert!(title_asc["nextBefore"].is_null());

    let (_, rating_desc) = call(
        &app,
        &format!("{RISKS}?sort=rating_desc"),
        Some(&operator),
        None,
    )
    .await;
    assert_eq!(
        ids(&rating_desc),
        vec![r_high_id, r_med_id, r_low_id, r_unassessed_id]
    );

    let (_, rating_asc) = call(
        &app,
        &format!("{RISKS}?sort=rating_asc"),
        Some(&operator),
        None,
    )
    .await;
    assert_eq!(
        ids(&rating_asc),
        vec![r_low_id, r_med_id, r_high_id, r_unassessed_id]
    );

    // Combining before + non-newest sort -> 400 invalid_request.
    assert_eq!(
        call(
            &app,
            &format!("{RISKS}?sort=title_asc&before={r_high_id}"),
            Some(&operator),
            None
        )
        .await,
        (StatusCode::BAD_REQUEST, json!({"error": "invalid_request"}))
    );

    // Owners list is sorted by display name and respects role read scope.
    let (_, full_page) = call(&app, RISKS, Some(&operator), None).await;
    let owner_ids: Vec<&str> = full_page["owners"]
        .as_array()
        .unwrap()
        .iter()
        .map(|p| p["id"].as_str().unwrap())
        .collect();
    assert_eq!(owner_ids, vec!["owner-b", "operator", "contributor"]);

    let (_, contrib_page) = call(&app, RISKS, Some(&contributor), None).await;
    let contrib_owners: Vec<&str> = contrib_page["owners"]
        .as_array()
        .unwrap()
        .iter()
        .map(|p| p["id"].as_str().unwrap())
        .collect();
    assert_eq!(contrib_owners, vec!["contributor"]);
}
