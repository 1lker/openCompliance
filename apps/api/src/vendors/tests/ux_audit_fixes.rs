use super::*;

async fn post_raw(app: &Router, path: &str, cookie: &str, body: Value) -> (StatusCode, Vec<u8>) {
    let request = Request::builder()
        .method("POST")
        .uri(path)
        .header(header::COOKIE, cookie)
        .header(header::ORIGIN, ORIGIN)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(body.to_string()))
        .unwrap();
    let response = app.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), 65536)
        .await
        .unwrap()
        .to_vec();
    (status, bytes)
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn owner_and_reopen_enforce_full_refusal_matrix() {
    let fx = fixture(Some(30)).await;
    let omar = sign_in(&fx.pool, &fx.app, &fx.workspace, "omar", Role::Operator).await;
    let reviewer = sign_in(&fx.pool, &fx.app, &fx.workspace, "auditor", Role::Reviewer).await;
    let tester = sign_in(&fx.pool, &fx.app, &fx.workspace, "qa", Role::Tester).await;
    let participant = sign_in(&fx.pool, &fx.app, &fx.workspace, "staff", Role::Participant).await;

    let other_ws = access::random_token().unwrap();
    let other_op = sign_in(&fx.pool, &fx.app, &other_ws, "foreign-op", Role::Operator).await;

    let open = fx
        .create("refusal-open", "Refusal Vendor", "internal", "none")
        .await;
    let open_id = open["id"].as_str().unwrap();
    let owner_path = format!("{VENDORS}/{open_id}/owner");
    let reopen_path = format!("{VENDORS}/{open_id}/reopen");

    // 1. Foreign workspace returns byte-identical 404 to a missing vendor ID on /owner.
    let foreign_owner_body = json!({
        "workspaceId": other_ws,
        "memberId": "foreign-op",
        "requestId": "foreign-owner-404",
        "expectedRevision": open["revision"],
        "ownerMemberId": "foreign-op",
    });
    let (foreign_status, foreign_bytes) =
        post_raw(&fx.app, &owner_path, &other_op, foreign_owner_body.clone()).await;
    let (missing_status, missing_bytes) = post_raw(
        &fx.app,
        &format!("{VENDORS}/999999999/owner"),
        &other_op,
        foreign_owner_body,
    )
    .await;
    assert_eq!(foreign_status, StatusCode::NOT_FOUND);
    assert_eq!(missing_status, StatusCode::NOT_FOUND);
    assert_eq!(foreign_bytes, missing_bytes);

    // 2. Assigning an operator from another workspace, or one who cannot open vendors, as
    //    ownerMemberId returns 404.
    sqlx::query(
        "INSERT INTO workspace_members (workspace_id, member_id, role, presets)
         VALUES ($1, 'cora', 'operator', ARRAY['control_owner']::member_preset[])",
    )
    .bind(&fx.workspace)
    .execute(&fx.pool)
    .await
    .unwrap();
    for target in ["foreign-op", "cora"] {
        let (status, _) = call(
            &fx.app,
            &owner_path,
            Some(&fx.operator),
            Some(json!({
                "workspaceId": fx.workspace,
                "memberId": "priya",
                "requestId": format!("owner-target-{target}"),
                "expectedRevision": open["revision"],
                "ownerMemberId": target,
            })),
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{target}");
    }

    //    A CSV row that names such a person takes the default owner, with a note.
    let (status, preview) = call(
        &fx.app,
        "/api/vendors/import/preview",
        Some(&fx.operator),
        Some(json!({
            "workspaceId": fx.workspace,
            "memberId": "priya",
            "defaultOwnerMemberId": "priya",
            "csv": "name,service,country,data_shared,processing_role,owner\nPaper Mill,Printing,France,none,none,cora\n",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{preview}");
    assert_eq!(preview["rows"][0]["owner"]["id"], "priya", "{preview}");
    assert_eq!(preview["rows"][0]["notes"][0]["code"], "owner_no_access");

    // 3. Malformed ownerMemberId returns 400.
    for bad_owner in ["", "bad member!", "owner/slash"] {
        let (status, _) = call(
            &fx.app,
            &owner_path,
            Some(&fx.operator),
            Some(json!({
                "workspaceId": fx.workspace,
                "memberId": "priya",
                "requestId": format!("owner-bad-{}", bad_owner.len()),
                "expectedRevision": open["revision"],
                "ownerMemberId": bad_owner,
            })),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "owner={bad_owner:?}");
    }

    // 4. Wrong roles return 403 role_not_allowed on /owner and /reopen.
    for (cookie, member_id) in [
        (&reviewer, "auditor"),
        (&tester, "qa"),
        (&participant, "staff"),
    ] {
        let (status, err) = call(
            &fx.app,
            &owner_path,
            Some(cookie),
            Some(json!({
                "workspaceId": fx.workspace,
                "memberId": member_id,
                "requestId": format!("owner-role-{member_id}"),
                "expectedRevision": open["revision"],
                "ownerMemberId": "omar",
            })),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{err}");
        assert_eq!(err["error"], "role_not_allowed");

        let (status, err) = call(
            &fx.app,
            &reopen_path,
            Some(cookie),
            Some(json!({
                "workspaceId": fx.workspace,
                "memberId": member_id,
                "requestId": format!("reopen-role-{member_id}"),
                "expectedRevision": open["revision"],
                "reason": "Should be forbidden.",
            })),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{err}");
        assert_eq!(err["error"], "role_not_allowed");
    }

    // 5. Reopening a non-ended vendor returns 409 vendor_not_ended.
    let (status, err) = call(
        &fx.app,
        &reopen_path,
        Some(&fx.operator),
        Some(json!({
            "workspaceId": fx.workspace,
            "memberId": "priya",
            "requestId": "reopen-open-vendor",
            "expectedRevision": open["revision"],
            "reason": "Not ended yet.",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{err}");
    assert_eq!(err["error"], "vendor_not_ended");

    // 6. Change owner, then verify 409 request_id_reused with differing payload and 409 revision_changed.
    let (status, moved) = call(
        &fx.app,
        &owner_path,
        Some(&fx.operator),
        Some(json!({
            "workspaceId": fx.workspace,
            "memberId": "priya",
            "requestId": "owner-reuse-key",
            "expectedRevision": open["revision"],
            "ownerMemberId": "omar",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{moved}");

    let (status, reused) = call(
        &fx.app,
        &owner_path,
        Some(&fx.operator),
        Some(json!({
            "workspaceId": fx.workspace,
            "memberId": "priya",
            "requestId": "owner-reuse-key",
            "expectedRevision": open["revision"],
            "ownerMemberId": "priya",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{reused}");
    assert_eq!(reused["error"], "request_id_reused");

    let (status, stale) = call(
        &fx.app,
        &owner_path,
        Some(&omar),
        Some(json!({
            "workspaceId": fx.workspace,
            "memberId": "omar",
            "requestId": "owner-stale-check",
            "expectedRevision": 1,
            "ownerMemberId": "priya",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{stale}");
    assert_eq!(stale["error"], "revision_changed");

    // 7. Offboard vendor, then check /owner (409 vendor_ended) and /reopen refusals.
    let ended = fx
        .changed(
            &moved["vendor"],
            "offboarding",
            "refusal-end",
            json!({
                "endedOn": fx.today.to_string(),
                "dataDisposition": "deleted",
                "confirmation": "Confirmed.",
            }),
        )
        .await;

    let (status, ended_owner) = call(
        &fx.app,
        &owner_path,
        Some(&fx.operator),
        Some(json!({
            "workspaceId": fx.workspace,
            "memberId": "priya",
            "requestId": "owner-when-ended",
            "expectedRevision": ended["revision"],
            "ownerMemberId": "priya",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{ended_owner}");
    assert_eq!(ended_owner["error"], "vendor_ended");

    // Foreign workspace returns byte-identical 404 to a missing vendor ID on /reopen.
    let foreign_reopen_body = json!({
        "workspaceId": other_ws,
        "memberId": "foreign-op",
        "requestId": "foreign-reopen-404",
        "expectedRevision": ended["revision"],
        "reason": "Cross-workspace attempt.",
    });
    let (foreign_status, foreign_bytes) = post_raw(
        &fx.app,
        &reopen_path,
        &other_op,
        foreign_reopen_body.clone(),
    )
    .await;
    let (missing_status, missing_bytes) = post_raw(
        &fx.app,
        &format!("{VENDORS}/999999999/reopen"),
        &other_op,
        foreign_reopen_body,
    )
    .await;
    assert_eq!(foreign_status, StatusCode::NOT_FOUND);
    assert_eq!(missing_status, StatusCode::NOT_FOUND);
    assert_eq!(foreign_bytes, missing_bytes);

    // Stale expectedRevision on /reopen returns 409 revision_changed.
    let (status, stale_reopen) = call(
        &fx.app,
        &reopen_path,
        Some(&fx.operator),
        Some(json!({
            "workspaceId": fx.workspace,
            "memberId": "priya",
            "requestId": "reopen-stale-check",
            "expectedRevision": 1,
            "reason": "Stale revision.",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{stale_reopen}");
    assert_eq!(stale_reopen["error"], "revision_changed");

    // Reopen, then verify 409 request_id_reused when the same requestId carries a different reason.
    let (status, reopened) = call(
        &fx.app,
        &reopen_path,
        Some(&fx.operator),
        Some(json!({
            "workspaceId": fx.workspace,
            "memberId": "priya",
            "requestId": "reopen-reuse-key",
            "expectedRevision": ended["revision"],
            "reason": "First reopen reason.",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{reopened}");

    let (status, reused_reopen) = call(
        &fx.app,
        &reopen_path,
        Some(&fx.operator),
        Some(json!({
            "workspaceId": fx.workspace,
            "memberId": "priya",
            "requestId": "reopen-reuse-key",
            "expectedRevision": ended["revision"],
            "reason": "Different reopen reason.",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{reused_reopen}");
    assert_eq!(reused_reopen["error"], "request_id_reused");
}
