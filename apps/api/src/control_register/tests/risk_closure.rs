use axum::http::Method;

use super::*;

const RISKS: &str = "/api/program/risks";

async fn call_raw(
    app: &Router,
    method: Method,
    path: &str,
    cookie: Option<&str>,
    body: Option<Value>,
) -> (StatusCode, Vec<u8>) {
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
    (status, bytes.to_vec())
}

async fn call_method(
    app: &Router,
    method: Method,
    path: &str,
    cookie: Option<&str>,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let (status, bytes) = call_raw(app, method, path, cookie, body).await;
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
    let (status, _) = call(&crate::api_tokens::tests::webhook_app(&pool), "/api/notifications/destinations", Some(&operator),
        Some(json!({"name":"Lifecycle","kind":"webhook","url":"https://hooks.example/changes","events":[],"recordEvents":["risk.updated"]}))).await;
    assert_eq!(status, StatusCode::CREATED);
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
    let foreign_close_body = json!({
        "workspaceId": foreign_workspace, "memberId": "operator",
        "requestId": "foreign-close-1", "expectedRevision": 1,
        "reason": "Cross-workspace attempt."
    });
    let (foreign_close_status, foreign_close_bytes) = call_raw(
        &app,
        Method::POST,
        &close_path,
        Some(&foreign),
        Some(foreign_close_body.clone()),
    )
    .await;
    let (missing_close_status, missing_close_bytes) = call_raw(
        &app,
        Method::POST,
        &format!("{RISKS}/999999999/close"),
        Some(&foreign),
        Some(foreign_close_body),
    )
    .await;
    assert_eq!(foreign_close_status, StatusCode::NOT_FOUND);
    assert_eq!(missing_close_status, StatusCode::NOT_FOUND);
    assert_eq!(foreign_close_bytes, missing_close_bytes);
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
                "workspaceId": workspace, "memberId": "operator", "requestId": "cancel-closed",
                "expectedRevision": 1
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

    // Reopen refusals while closed: role, foreign workspace (byte-identical 404), session binding,
    // blank reason, and stale revision.
    let reopen_body = json!({
        "workspaceId": workspace, "memberId": "operator", "requestId": "reopen-1",
        "expectedRevision": 1, "reason": "Staging subnet still has a legacy jump host."
    });
    for cookie in [&reviewer, &contributor] {
        assert_eq!(
            call(&app, &reopen_path, Some(cookie), Some(reopen_body.clone())).await,
            (StatusCode::FORBIDDEN, json!({"error": "role_not_allowed"}))
        );
    }
    let foreign_reopen_body = json!({
        "workspaceId": foreign_workspace, "memberId": "operator", "requestId": "foreign-reopen-1",
        "expectedRevision": 1, "reason": "Cross-workspace reopen attempt."
    });
    let (foreign_reopen_status, foreign_reopen_bytes) = call_raw(
        &app,
        Method::POST,
        &reopen_path,
        Some(&foreign),
        Some(foreign_reopen_body.clone()),
    )
    .await;
    let (missing_reopen_status, missing_reopen_bytes) = call_raw(
        &app,
        Method::POST,
        &format!("{RISKS}/999999999/reopen"),
        Some(&foreign),
        Some(foreign_reopen_body),
    )
    .await;
    assert_eq!(foreign_reopen_status, StatusCode::NOT_FOUND);
    assert_eq!(missing_reopen_status, StatusCode::NOT_FOUND);
    assert_eq!(foreign_reopen_bytes, missing_reopen_bytes);
    assert_eq!(
        call(&app, &reopen_path, Some(&owner), Some(reopen_body.clone())).await,
        (
            StatusCode::FORBIDDEN,
            json!({"error": "session_binding_mismatch"})
        )
    );
    let mut blank_reopen = reopen_body.clone();
    blank_reopen["reason"] = json!("   ");
    assert_eq!(
        call(&app, &reopen_path, Some(&operator), Some(blank_reopen)).await,
        (StatusCode::BAD_REQUEST, json!({"error": "reason_required"}))
    );
    let mut stale_reopen = reopen_body.clone();
    stale_reopen["expectedRevision"] = json!(2);
    assert_eq!(
        call(&app, &reopen_path, Some(&operator), Some(stale_reopen)).await,
        (StatusCode::CONFLICT, json!({"error": "revision_changed"}))
    );

    // Reopen with reason restores mutations and preserves history.
    let (status, reopened) = call(
        &app,
        &reopen_path,
        Some(&operator),
        Some(reopen_body.clone()),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{reopened}");
    assert!(reopened["risk"]["closure"].is_null());

    // Exact replay of reopen -> 200 OK; reused requestId with different reason -> 409 request_id_reused;
    // second reopen -> 409 risk_not_closed.
    assert_eq!(
        call(
            &app,
            &reopen_path,
            Some(&operator),
            Some(reopen_body.clone())
        )
        .await,
        (StatusCode::OK, reopened)
    );
    let mut reused_reopen = reopen_body;
    reused_reopen["reason"] = json!("Different reopen reason.");
    assert_eq!(
        call(&app, &reopen_path, Some(&operator), Some(reused_reopen)).await,
        (StatusCode::CONFLICT, json!({"error": "request_id_reused"}))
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

    let versions: Vec<i64> = sqlx::query_scalar(
        "SELECT (message->>'version')::bigint FROM notification_deliveries
         WHERE workspace_id=$1 AND event='risk.updated' AND message->>'id'=$2 ORDER BY id",
    )
    .bind(&workspace)
    .bind(risk_id)
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(versions, [2, 3, 4]);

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
        "workspaceId": workspace, "memberId": "operator", "requestId": "cancel-ti-1",
        "expectedRevision": 1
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
    assert_eq!(cancelled["item"]["revision"], 2);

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
                "workspaceId": workspace, "memberId": "operator", "requestId": "cancel-ti-1-again",
                "expectedRevision": 2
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

    // Each page counts the Open and Closed lists under the search and facets; an acceptance status
    // narrows only the Open count, and open or closed are the lists themselves.
    assert_eq!(
        by_open["counts"],
        json!({ "open": 3, "closed": 1 }),
        "{by_open}"
    );
    assert_eq!(
        by_closed["counts"],
        json!({ "open": 3, "closed": 1 }),
        "{by_closed}"
    );
    assert_eq!(
        by_needs_acc["counts"],
        json!({ "open": 1, "closed": 1 }),
        "{by_needs_acc}"
    );
    assert_eq!(
        by_not_set["counts"],
        json!({ "open": 1, "closed": 1 }),
        "{by_not_set}"
    );
    assert_eq!(
        by_owner["counts"],
        json!({ "open": 1, "closed": 0 }),
        "{by_owner}"
    );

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

    let (_, title_desc) = call(
        &app,
        &format!("{RISKS}?sort=title_desc"),
        Some(&operator),
        None,
    )
    .await;
    assert_eq!(
        ids(&title_desc),
        vec![r_high_id, r_low_id, r_unassessed_id, r_med_id]
    );
    assert_eq!(title_desc["hasMore"], false);
    assert!(title_desc["nextBefore"].is_null());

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

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn frozen_snapshot_excludes_closed_risks() {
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

    let (status, ctrl) = call(
        &app,
        CONTROLS,
        Some(&operator),
        Some(json!({
            "workspaceId": workspace, "memberId": "operator", "requestId": "snap-ctrl",
            "title": "Rotate service keys", "objective": "Rotate keys regularly.",
            "scope": "API", "ownerMemberId": "operator", "applicability": "applicable",
            "nextReviewOn": "2027-06-01"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{ctrl}");
    let ctrl_id = ctrl["control"]["id"].as_str().unwrap();

    let (status, open_risk) = call(
        &app,
        RISKS,
        Some(&operator),
        Some(json!({
            "workspaceId": workspace, "memberId": "operator", "requestId": "snap-open-risk",
            "title": "Active database failover risk", "riskStatement": "Failover untested.",
            "ownerMemberId": "operator", "likelihood": "medium", "impact": "high",
            "treatment": { "strategy": "mitigate", "rationale": "Test failover." }
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{open_risk}");
    let open_risk_id = open_risk["risk"]["id"].as_str().unwrap();

    let (status, closed_risk) = call(
        &app,
        RISKS,
        Some(&operator),
        Some(json!({
            "workspaceId": workspace, "memberId": "operator", "requestId": "snap-closed-risk",
            "title": "Decommissioned VPN risk", "riskStatement": "Old VPN hardware.",
            "ownerMemberId": "operator", "likelihood": "high", "impact": "high",
            "treatment": { "strategy": "mitigate", "rationale": "Retire VPN." }
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{closed_risk}");
    let closed_risk_id = closed_risk["risk"]["id"].as_str().unwrap();

    // Link a control and add an active treatment item to the risk before closing it.
    let (status, _) = call(
        &app,
        &format!("{RISKS}/{closed_risk_id}/treatment-controls"),
        Some(&operator),
        Some(json!({
            "workspaceId": workspace, "memberId": "operator",
            "expectedRiskRevision": 1, "controlId": ctrl_id, "controlRevision": 1
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let (status, _) = call(
        &app,
        &format!("{RISKS}/{closed_risk_id}/treatment-items"),
        Some(&operator),
        Some(json!({
            "workspaceId": workspace, "memberId": "operator", "requestId": "snap-closed-item",
            "title": "Retire VPN appliance", "description": null, "ownerMemberId": "operator",
            "dueOn": "2027-04-01", "status": "open", "controlId": ctrl_id
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);

    // Close the second risk BEFORE freezing the snapshot.
    let (status, _) = call(
        &app,
        &format!("{RISKS}/{closed_risk_id}/close"),
        Some(&operator),
        Some(json!({
            "workspaceId": workspace, "memberId": "operator", "requestId": "snap-close-req",
            "expectedRevision": 1, "reason": "VPN appliance removed from network."
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let (status, snap) = call(
        &app,
        &format!("{RISKS}/snapshots"),
        Some(&operator),
        Some(json!({
            "workspaceId": workspace, "memberId": "operator", "requestId": "snap-after-close",
            "title": "Post-closure ISO risk snapshot", "notes": null
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{snap}");
    assert_eq!(snap["snapshot"]["riskCount"], 1, "{snap}");
    let frozen_ids: Vec<&str> = snap["snapshot"]["risks"]
        .as_array()
        .unwrap()
        .iter()
        .map(|entry| entry["riskId"].as_str().unwrap())
        .collect();
    assert_eq!(frozen_ids, vec![open_risk_id], "{snap}");
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn setup_checklist_and_needs_attention_exclude_closed_risks() {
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
    let _former = sign_in(&pool, &app, &workspace, "former-owner", Role::Operator).await;

    let (status, assessed_risk) = call(
        &app,
        RISKS,
        Some(&operator),
        Some(json!({
            "workspaceId": workspace, "memberId": "operator", "requestId": "sc-assessed",
            "title": "Assessed active risk", "riskStatement": "Already assessed.",
            "ownerMemberId": "operator", "likelihood": "low", "impact": "medium",
            "treatment": { "strategy": "mitigate", "rationale": "Monitored." }
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{assessed_risk}");

    let (status, unassessed_risk) = call(
        &app,
        RISKS,
        Some(&operator),
        Some(json!({
            "workspaceId": workspace, "memberId": "operator", "requestId": "sc-unassessed",
            "title": "Duplicate unassessed risk", "riskStatement": "Duplicate entry.",
            "ownerMemberId": "former-owner"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{unassessed_risk}");
    let unassessed_id = unassessed_risk["risk"]["id"].as_str().unwrap();

    // Demote former-owner so the open risk surfaces in Needs attention -> missingOwners.
    sqlx::query(
        "UPDATE workspace_members SET role = 'reviewer'
         WHERE workspace_id = $1 AND member_id = 'former-owner'",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();

    let find_risks_step = |body: &Value| -> Value {
        body["stages"]
            .as_array()
            .unwrap()
            .iter()
            .flat_map(|stage| stage["steps"].as_array().unwrap())
            .find(|step| step["key"] == "risks_assessed")
            .unwrap()
            .clone()
    };

    let (status, checklist_before) = call(
        &app,
        "/api/workspace/setup-checklist",
        Some(&operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{checklist_before}");
    let step_before = find_risks_step(&checklist_before);
    assert_eq!(step_before["state"], "to_do", "{step_before}");
    assert_eq!(step_before["counts"][0]["done"], 1, "{step_before}");
    assert_eq!(step_before["counts"][0]["total"], 2, "{step_before}");

    let (status, attention_before) = call(
        &app,
        "/api/workspace/readiness/needs-attention",
        Some(&operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{attention_before}");
    assert!(
        attention_before["groups"]["missingOwners"]["rows"]
            .as_array()
            .unwrap()
            .iter()
            .any(|row| row["recordKind"] == "risk" && row["id"] == unassessed_id),
        "{attention_before}"
    );

    // Close the duplicate unassessed risk.
    let (status, _) = call(
        &app,
        &format!("{RISKS}/{unassessed_id}/close"),
        Some(&operator),
        Some(json!({
            "workspaceId": workspace, "memberId": "operator", "requestId": "sc-close",
            "expectedRevision": 1, "reason": "Duplicate of Assessed active risk."
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // Both Setup checklist and Needs attention exclude the closed risk.
    let (status, checklist_after) = call(
        &app,
        "/api/workspace/setup-checklist",
        Some(&operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{checklist_after}");
    let step_after = find_risks_step(&checklist_after);
    assert_eq!(step_after["state"], "done", "{step_after}");
    assert_eq!(step_after["counts"][0]["done"], 1, "{step_after}");
    assert_eq!(step_after["counts"][0]["total"], 1, "{step_after}");

    let (status, attention_after) = call(
        &app,
        "/api/workspace/readiness/needs-attention",
        Some(&operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{attention_after}");
    assert!(
        !attention_after["groups"]["missingOwners"]["rows"]
            .as_array()
            .unwrap()
            .iter()
            .any(|row| row["recordKind"] == "risk" && row["id"] == unassessed_id),
        "{attention_after}"
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn risk_closure_reopen_and_cancel_record_distinct_workspace_activity() {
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
    sqlx::query(
        "INSERT INTO workspace_member_profiles (workspace_id, member_id, display_name)
         VALUES ($1, 'operator', 'Priya Shah')",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();

    let (status, created) = call(
        &app,
        RISKS,
        Some(&operator),
        Some(json!({
            "workspaceId": workspace, "memberId": "operator", "requestId": "act-risk-1",
            "title": "Legacy SSH bastion exposure", "riskStatement": "Shared bastion host.",
            "ownerMemberId": "operator", "likelihood": "medium", "impact": "high",
            "treatment": { "strategy": "mitigate", "rationale": "Move to SSM." }
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let risk_id = created["risk"]["id"].as_str().unwrap();

    let (status, item) = call(
        &app,
        &format!("{RISKS}/{risk_id}/treatment-items"),
        Some(&operator),
        Some(json!({
            "workspaceId": workspace, "memberId": "operator", "requestId": "act-item-1",
            "title": "Rotate bastion host keys", "description": null, "ownerMemberId": "operator",
            "dueOn": "2027-05-01", "status": "open", "controlId": null
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{item}");
    let item_id = item["item"]["id"].as_str().unwrap();

    let (status, _) = call(
        &app,
        &format!("{RISKS}/{risk_id}/treatment-items/{item_id}/cancel"),
        Some(&operator),
        Some(json!({
            "workspaceId": workspace, "memberId": "operator", "requestId": "act-cancel-1",
            "expectedRevision": 1
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let close_reason = "Bastion host retired after SSM rollout.";
    let (status, _) = call(
        &app,
        &format!("{RISKS}/{risk_id}/close"),
        Some(&operator),
        Some(json!({
            "workspaceId": workspace, "memberId": "operator", "requestId": "act-close-1",
            "expectedRevision": 1, "reason": close_reason
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let reopen_reason = "Secondary staging jump box still uses SSH keys.";
    let (status, _) = call(
        &app,
        &format!("{RISKS}/{risk_id}/reopen"),
        Some(&operator),
        Some(json!({
            "workspaceId": workspace, "memberId": "operator", "requestId": "act-reopen-1",
            "expectedRevision": 1, "reason": reopen_reason
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // Filter by each distinct event kind.
    let (status, closed_act) = call(
        &app,
        "/api/workspace/activity?kind=risk_closed",
        Some(&operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{closed_act}");
    let closed_events = closed_act["events"].as_array().unwrap();
    assert_eq!(closed_events.len(), 1, "{closed_act}");
    assert_eq!(closed_events[0]["kind"], "risk_closed");
    assert_eq!(closed_events[0]["member"]["displayName"], "Priya Shah");
    assert_eq!(closed_events[0]["riskId"], risk_id);
    assert_eq!(closed_events[0]["riskTitle"], "Legacy SSH bastion exposure");
    assert_eq!(closed_events[0]["riskLifecycleReason"], close_reason);

    let (status, reopened_act) = call(
        &app,
        "/api/workspace/activity?kind=risk_reopened",
        Some(&operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{reopened_act}");
    let reopened_events = reopened_act["events"].as_array().unwrap();
    assert_eq!(reopened_events.len(), 1, "{reopened_act}");
    assert_eq!(reopened_events[0]["kind"], "risk_reopened");
    assert_eq!(reopened_events[0]["member"]["displayName"], "Priya Shah");
    assert_eq!(reopened_events[0]["riskId"], risk_id);
    assert_eq!(reopened_events[0]["riskLifecycleReason"], reopen_reason);

    let (status, cancelled_act) = call(
        &app,
        "/api/workspace/activity?kind=risk_treatment_item_cancelled",
        Some(&operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{cancelled_act}");
    let cancelled_events = cancelled_act["events"].as_array().unwrap();
    assert_eq!(cancelled_events.len(), 1, "{cancelled_act}");
    assert_eq!(cancelled_events[0]["kind"], "risk_treatment_item_cancelled");
    assert_eq!(cancelled_events[0]["member"]["displayName"], "Priya Shah");
    assert_eq!(cancelled_events[0]["riskId"], risk_id);
    assert_eq!(
        cancelled_events[0]["riskTitle"],
        "Legacy SSH bastion exposure"
    );
    assert_eq!(
        cancelled_events[0]["riskTreatmentItemTitle"],
        "Rotate bastion host keys"
    );

    // Filterable by recordType=risk & recordId=<risk_id>, and searchable by reason text.
    let (status, by_risk) = call(
        &app,
        &format!("/api/workspace/activity?recordType=risk&recordId={risk_id}"),
        Some(&operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{by_risk}");
    let risk_kinds: Vec<&str> = by_risk["events"]
        .as_array()
        .unwrap()
        .iter()
        .map(|event| event["kind"].as_str().unwrap())
        .collect();
    assert_eq!(
        risk_kinds,
        vec![
            "risk_reopened",
            "risk_closed",
            "risk_treatment_item_cancelled"
        ]
    );

    let (status, by_reason) = call(
        &app,
        "/api/workspace/activity?q=SSM+rollout",
        Some(&operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{by_reason}");
    assert_eq!(by_reason["events"].as_array().unwrap().len(), 1);
    assert_eq!(by_reason["events"][0]["kind"], "risk_closed");

    // Activity CSV export includes plain labels and reasons.
    let (status, csv_bytes) = call_raw(
        &app,
        Method::GET,
        &format!("/api/workspace/activity/export?format=csv&recordType=risk&recordId={risk_id}"),
        Some(&operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let csv = String::from_utf8(csv_bytes).unwrap();
    assert!(csv.contains("risk_closed,Risk closed,"), "{csv}");
    assert!(csv.contains(close_reason), "{csv}");
    assert!(csv.contains("risk_reopened,Risk reopened,"), "{csv}");
    assert!(csv.contains(reopen_reason), "{csv}");
    assert!(
        csv.contains("risk_treatment_item_cancelled,Risk treatment plan item cancelled,"),
        "{csv}"
    );
    assert!(
        csv.contains("Treatment plan item: Rotate bastion host keys"),
        "{csv}"
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn treatment_item_cancel_refusals_and_expected_revision() {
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

    let (status, r1) = call(
        &app,
        RISKS,
        Some(&operator),
        Some(json!({
            "workspaceId": workspace, "memberId": "operator", "requestId": "cancel-r1",
            "title": "Risk one", "riskStatement": "Statement one.", "ownerMemberId": "operator"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{r1}");
    let r1_id = r1["risk"]["id"].as_str().unwrap();

    let (status, r2) = call(
        &app,
        RISKS,
        Some(&operator),
        Some(json!({
            "workspaceId": workspace, "memberId": "operator", "requestId": "cancel-r2",
            "title": "Risk two", "riskStatement": "Statement two.", "ownerMemberId": "operator"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{r2}");
    let r2_id = r2["risk"]["id"].as_str().unwrap();

    let (status, item) = call(
        &app,
        &format!("{RISKS}/{r1_id}/treatment-items"),
        Some(&operator),
        Some(json!({
            "workspaceId": workspace, "memberId": "operator", "requestId": "cancel-item-1",
            "title": "Enable key rotation", "description": null, "ownerMemberId": "operator",
            "dueOn": "2028-01-01", "status": "open", "controlId": null
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{item}");
    let item_id = item["item"]["id"].as_str().unwrap();
    let cancel_path = format!("{RISKS}/{r1_id}/treatment-items/{item_id}/cancel");

    let cancel_body = json!({
        "workspaceId": workspace, "memberId": "operator",
        "requestId": "cancel-rev-test", "expectedRevision": 1
    });

    // Wrong roles -> 403 role_not_allowed.
    for cookie in [&reviewer, &contributor] {
        assert_eq!(
            call(&app, &cancel_path, Some(cookie), Some(cancel_body.clone())).await,
            (StatusCode::FORBIDDEN, json!({"error": "role_not_allowed"}))
        );
    }

    // Session binding mismatch -> 403 session_binding_mismatch.
    assert_eq!(
        call(&app, &cancel_path, Some(&owner), Some(cancel_body.clone())).await,
        (
            StatusCode::FORBIDDEN,
            json!({"error": "session_binding_mismatch"})
        )
    );

    // Real foreign-workspace call gets a byte-identical 404 to a missing item.
    let foreign_body = json!({
        "workspaceId": foreign_workspace, "memberId": "operator",
        "requestId": "foreign-cancel", "expectedRevision": 1
    });
    let (foreign_status, foreign_bytes) = call_raw(
        &app,
        Method::POST,
        &cancel_path,
        Some(&foreign),
        Some(foreign_body.clone()),
    )
    .await;
    let (missing_status, missing_bytes) = call_raw(
        &app,
        Method::POST,
        &format!("{RISKS}/999999999/treatment-items/999999999/cancel"),
        Some(&foreign),
        Some(foreign_body),
    )
    .await;
    assert_eq!(foreign_status, StatusCode::NOT_FOUND);
    assert_eq!(missing_status, StatusCode::NOT_FOUND);
    assert_eq!(foreign_bytes, missing_bytes);

    // Mismatched risk_id gets a byte-identical 404 to a missing item.
    let (mismatch_status, mismatch_bytes) = call_raw(
        &app,
        Method::POST,
        &format!("{RISKS}/{r2_id}/treatment-items/{item_id}/cancel"),
        Some(&operator),
        Some(cancel_body.clone()),
    )
    .await;
    let (missing_op_status, missing_op_bytes) = call_raw(
        &app,
        Method::POST,
        &format!("{RISKS}/{r2_id}/treatment-items/999999999/cancel"),
        Some(&operator),
        Some(cancel_body.clone()),
    )
    .await;
    assert_eq!(mismatch_status, StatusCode::NOT_FOUND);
    assert_eq!(missing_op_status, StatusCode::NOT_FOUND);
    assert_eq!(mismatch_bytes, missing_op_bytes);

    // Concurrent update bumps revision from 1 to 2; cancelling with stale expectedRevision 1 -> 409 revision_changed.
    let (status, updated) = call_method(
        &app,
        Method::PUT,
        &format!("{RISKS}/{r1_id}/treatment-items/{item_id}"),
        Some(&operator),
        Some(json!({
            "workspaceId": workspace, "memberId": "operator", "expectedRevision": 1,
            "title": "Enable key rotation", "description": "Done", "ownerMemberId": "operator",
            "dueOn": "2028-01-01", "status": "completed", "controlId": null
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{updated}");
    assert_eq!(updated["item"]["revision"], 2);

    assert_eq!(
        call(&app, &cancel_path, Some(&operator), Some(cancel_body)).await,
        (StatusCode::CONFLICT, json!({"error": "revision_changed"}))
    );

    // Cancel with expectedRevision 2 succeeds and bumps revision to 3.
    let cancel_rev2 = json!({
        "workspaceId": workspace, "memberId": "operator",
        "requestId": "cancel-rev-2", "expectedRevision": 2
    });
    let (status, cancelled) = call(
        &app,
        &cancel_path,
        Some(&operator),
        Some(cancel_rev2.clone()),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{cancelled}");
    assert_eq!(cancelled["item"]["revision"], 3);
    assert!(cancelled["item"]["cancelledAt"].is_string());

    // Exact replay -> 200 OK; same requestId with different expectedRevision -> 409 request_id_reused;
    // new requestId -> 409 item_already_cancelled.
    assert_eq!(
        call(&app, &cancel_path, Some(&operator), Some(cancel_rev2)).await,
        (StatusCode::OK, cancelled)
    );
    assert_eq!(
        call(
            &app,
            &cancel_path,
            Some(&operator),
            Some(json!({
                "workspaceId": workspace, "memberId": "operator",
                "requestId": "cancel-rev-2", "expectedRevision": 1
            }))
        )
        .await,
        (StatusCode::CONFLICT, json!({"error": "request_id_reused"}))
    );
    assert_eq!(
        call(
            &app,
            &cancel_path,
            Some(&operator),
            Some(json!({
                "workspaceId": workspace, "memberId": "operator",
                "requestId": "cancel-rev-3", "expectedRevision": 3
            }))
        )
        .await,
        (
            StatusCode::CONFLICT,
            json!({"error": "item_already_cancelled"})
        )
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn risk_register_rating_sort_matches_filter_and_paginates_sorted_pages() {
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

    let create = |req_id: String,
                  title: String,
                  likelihood: Option<&'static str>,
                  impact: Option<&'static str>| {
        let app = app.clone();
        let workspace = workspace.clone();
        let operator = operator.clone();
        async move {
            let (status, resp) = call(
                &app,
                RISKS,
                Some(&operator),
                Some(json!({
                    "workspaceId": workspace, "memberId": "operator", "requestId": req_id,
                    "title": title, "riskStatement": "Statement.", "ownerMemberId": "operator",
                    "likelihood": likelihood, "impact": impact
                })),
            )
            .await;
            assert_eq!(status, StatusCode::CREATED, "{resp}");
            resp["risk"]["id"].as_str().unwrap().to_owned()
        }
    };

    // Create risks spanning High x High, High x Low (peak High), Medium x Medium (peak Medium),
    // Low x Low (peak Low), and Not assessed.
    let id_hh = create(
        "rs-hh".into(),
        "Item 01 HH".into(),
        Some("high"),
        Some("high"),
    )
    .await;
    let id_hl = create(
        "rs-hl".into(),
        "Item 02 HL".into(),
        Some("high"),
        Some("low"),
    )
    .await;
    let id_mm = create(
        "rs-mm".into(),
        "Item 03 MM".into(),
        Some("medium"),
        Some("medium"),
    )
    .await;
    let id_ll = create(
        "rs-ll".into(),
        "Item 04 LL".into(),
        Some("low"),
        Some("low"),
    )
    .await;
    let id_na = create("rs-na".into(), "Item 05 NA".into(), None, None).await;

    let ids = |page: &Value| -> Vec<String> {
        page["risks"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| r["id"].as_str().unwrap().to_owned())
            .collect()
    };

    // High x Low (filtered under rating=high) must sort above Medium x Medium (rating=medium) on rating_desc
    // and above Medium x Medium on rating_asc (i.e. Medium x Medium before High x Low).
    let (_, high_filtered) =
        call(&app, &format!("{RISKS}?rating=high"), Some(&operator), None).await;
    assert_eq!(ids(&high_filtered), vec![id_hl.clone(), id_hh.clone()]);

    let (_, rating_desc) = call(
        &app,
        &format!("{RISKS}?sort=rating_desc"),
        Some(&operator),
        None,
    )
    .await;
    assert_eq!(
        ids(&rating_desc),
        vec![
            id_hh.clone(),
            id_hl.clone(),
            id_mm.clone(),
            id_ll.clone(),
            id_na.clone()
        ]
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
        vec![
            id_ll.clone(),
            id_mm.clone(),
            id_hl.clone(),
            id_hh.clone(),
            id_na.clone()
        ]
    );

    // Add 28 more risks (33 total > 30 PAGE_SIZE) to test page=2, hasMore, title_desc, and before+page (400).
    for index in 6..=33 {
        let _ = create(
            format!("rs-pad-{index}"),
            format!("Item {index:02} padded"),
            Some("low"),
            Some("low"),
        )
        .await;
    }

    let (status, page1) = call(
        &app,
        &format!("{RISKS}?sort=title_asc&page=1"),
        Some(&operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{page1}");
    assert_eq!(page1["risks"].as_array().unwrap().len(), 30);
    assert_eq!(page1["hasMore"], true);
    assert!(page1["nextBefore"].is_null());

    let (status, page2) = call(
        &app,
        &format!("{RISKS}?sort=title_asc&page=2"),
        Some(&operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{page2}");
    assert_eq!(page2["risks"].as_array().unwrap().len(), 3);
    assert_eq!(page2["hasMore"], false);
    assert!(page2["nextBefore"].is_null());

    let mut all_titles: Vec<String> = page1["risks"]
        .as_array()
        .unwrap()
        .iter()
        .chain(page2["risks"].as_array().unwrap().iter())
        .map(|r| r["title"].as_str().unwrap().to_owned())
        .collect();
    let expected_titles = all_titles.clone();
    all_titles.sort_by_key(|a| a.to_lowercase());
    assert_eq!(expected_titles, all_titles);

    let (status, desc_page1) = call(
        &app,
        &format!("{RISKS}?sort=title_desc&page=1"),
        Some(&operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{desc_page1}");
    assert_eq!(desc_page1["risks"][0]["title"], "Item 33 padded");
    assert_eq!(desc_page1["hasMore"], true);

    // Combining before + page -> 400 invalid_request.
    assert_eq!(
        call(
            &app,
            &format!("{RISKS}?before={id_na}&page=2"),
            Some(&operator),
            None
        )
        .await,
        (StatusCode::BAD_REQUEST, json!({"error": "invalid_request"}))
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn risk_register_open_and_closed_lists_page_without_crossing() {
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

    // 33 risks, oldest first; closing two leaves 31 open, one more than a page.
    let mut created = Vec::new();
    for index in 1..=33 {
        let (status, resp) = call(
            &app,
            RISKS,
            Some(&operator),
            Some(json!({
                "workspaceId": workspace, "memberId": "operator", "requestId": format!("oc-{index}"),
                "title": format!("Risk {index:02}"), "riskStatement": "Statement.",
                "ownerMemberId": "operator", "likelihood": null, "impact": null
            })),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{resp}");
        created.push(resp["risk"]["id"].as_str().unwrap().to_owned());
    }
    // One closed risk among the newest page, one among the oldest.
    let closed_newer = created[30].clone();
    let closed_older = created[2].clone();
    for (risk_id, request_id) in [
        (&closed_newer, "close-newer"),
        (&closed_older, "close-older"),
    ] {
        let (status, resp) = call(
            &app,
            &format!("{RISKS}/{risk_id}/close"),
            Some(&operator),
            Some(json!({
                "workspaceId": workspace, "memberId": "operator", "requestId": request_id,
                "expectedRevision": 1, "reason": "Duplicate of another entry."
            })),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{resp}");
    }

    let ids = |page: &Value| -> Vec<String> {
        page["risks"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| r["id"].as_str().unwrap().to_owned())
            .collect()
    };
    let mut open_expected: Vec<String> = created
        .iter()
        .filter(|id| **id != closed_newer && **id != closed_older)
        .cloned()
        .collect();
    open_expected.reverse();

    // Open list, newest first, paged by cursor: every open risk once, no closed one.
    let (status, first) = call(&app, &format!("{RISKS}?status=open"), Some(&operator), None).await;
    assert_eq!(status, StatusCode::OK, "{first}");
    assert_eq!(first["risks"].as_array().unwrap().len(), 30);
    assert_eq!(first["hasMore"], true);
    let before = first["nextBefore"].as_str().unwrap().to_owned();
    let (status, second) = call(
        &app,
        &format!("{RISKS}?status=open&before={before}"),
        Some(&operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{second}");
    assert_eq!(second["hasMore"], false);
    assert!(second["nextBefore"].is_null());
    let mut open_paged = ids(&first);
    open_paged.extend(ids(&second));
    assert_eq!(open_paged, open_expected);

    // Open list sorted by title, paged by number: the same 31 risks.
    let (status, sorted_first) = call(
        &app,
        &format!("{RISKS}?status=open&sort=title_asc&page=1"),
        Some(&operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{sorted_first}");
    assert_eq!(sorted_first["hasMore"], true);
    let (status, sorted_second) = call(
        &app,
        &format!("{RISKS}?status=open&sort=title_asc&page=2"),
        Some(&operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{sorted_second}");
    assert_eq!(sorted_second["hasMore"], false);
    let mut sorted_paged = ids(&sorted_first);
    sorted_paged.extend(ids(&sorted_second));
    let mut sorted_expected = open_expected.clone();
    sorted_expected.reverse();
    assert_eq!(sorted_paged, sorted_expected);

    // Closed list: only the two closed risks, newest first.
    let (status, closed) = call(
        &app,
        &format!("{RISKS}?status=closed"),
        Some(&operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{closed}");
    assert_eq!(
        ids(&closed),
        vec![closed_newer.clone(), closed_older.clone()]
    );
    assert_eq!(closed["hasMore"], false);

    // Reopening moves a risk back to the Open list and out of the Closed one.
    let (status, resp) = call(
        &app,
        &format!("{RISKS}/{closed_newer}/reopen"),
        Some(&operator),
        Some(json!({
            "workspaceId": workspace, "memberId": "operator", "requestId": "reopen-newer",
            "expectedRevision": 1, "reason": "Still relevant."
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{resp}");
    let (_, closed) = call(
        &app,
        &format!("{RISKS}?status=closed"),
        Some(&operator),
        None,
    )
    .await;
    assert_eq!(ids(&closed), vec![closed_older.clone()]);
    let (_, first) = call(&app, &format!("{RISKS}?status=open"), Some(&operator), None).await;
    assert!(ids(&first).contains(&closed_newer));
    assert!(!ids(&first).contains(&closed_older));
}
