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

    // The owner of an item reads and finishes it without managing the program or reading the risk.
    // An item of somebody else reads to them exactly like a missing one.
    let (status, owned) = call(
        &app,
        &format!("{RISKS}/{r1_id}/treatment-items"),
        Some(&operator),
        Some(json!({
            "workspaceId": workspace, "memberId": "operator", "requestId": "owned-item-1",
            "title": "Rotate the old keys", "description": "Start with production.",
            "ownerMemberId": "contributor", "dueOn": "2028-01-01", "status": "open",
            "controlId": null
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{owned}");
    let items = format!("{RISKS}/{r1_id}/treatment-items");
    let owned_path = format!("{items}/{}", owned["item"]["id"].as_str().unwrap());
    let own_body = json!({
        "workspaceId": workspace, "memberId": "contributor", "expectedRevision": 1
    });
    for suffix in ["", "/complete"] {
        let (method, body) = if suffix.is_empty() {
            (Method::GET, None)
        } else {
            (Method::POST, Some(own_body.clone()))
        };
        let others = call_raw(
            &app,
            method.clone(),
            &format!("{items}/{item_id}{suffix}"),
            Some(&contributor),
            body.clone(),
        )
        .await;
        let missing = call_raw(
            &app,
            method.clone(),
            &format!("{items}/999999999{suffix}"),
            Some(&contributor),
            body.clone(),
        )
        .await;
        assert_eq!(others.0, StatusCode::NOT_FOUND);
        assert_eq!(others, missing);
        let (status, own) = call_method(
            &app,
            method,
            &format!("{owned_path}{suffix}"),
            Some(&contributor),
            body,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{own}");
        assert_eq!(
            own["item"]["status"],
            if suffix.is_empty() {
                "open"
            } else {
                "completed"
            }
        );
    }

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
