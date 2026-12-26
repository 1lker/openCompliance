use super::*;
use crate::capabilities::Preset;

async fn sign_in_presets(
    pool: &PgPool,
    app: &Router,
    workspace: &str,
    member: &str,
    presets: &[Preset],
) -> String {
    let cookie = sign_in(pool, app, workspace, member, Role::Operator).await;
    sqlx::query(
        "UPDATE workspace_members SET presets = $3 WHERE workspace_id = $1 AND member_id = $2",
    )
    .bind(workspace)
    .bind(member)
    .bind(presets)
    .execute(pool)
    .await
    .unwrap();
    cookie
}

/// The router with a webhook seal and an address lookup that never leaves the machine.
fn webhook_app(pool: &PgPool) -> Router {
    use open_compliance_views::notifications::destinations::{
        DestinationTestHooks, NotificationSeal,
    };
    router(pool)
        .layer(axum::Extension(std::sync::Arc::new(
            NotificationSeal::derive(&[42; 32]),
        )))
        .layer(axum::Extension(DestinationTestHooks {
            dns_lookup: std::sync::Arc::new(|_, port| {
                Box::pin(
                    async move { Ok(vec![std::net::SocketAddr::from(([93, 184, 216, 34], port))]) },
                )
            }),
            forward_to: None,
        }))
}

const URL_VAR: &str = "OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL";

async fn database() -> PgPool {
    crate::test_support::connect_and_migrate_env(URL_VAR).await
}

fn router(pool: &PgPool) -> Router {
    crate::app(
        AppState {
            pool: pool.clone(),
            evidence_store: None,
            access: AccessPolicy::new(ORIGIN, false, false).unwrap(),
            oidc: None,
            github: None,
        },
        Path::new("unused"),
    )
}

async fn put(app: &Router, path: &str, cookie: &str, body: Value) -> (StatusCode, Value) {
    let response = app
        .clone()
        .oneshot(
            Request::put(path)
                .header(header::ORIGIN, ORIGIN)
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::COOKIE, cookie)
                .body(Body::from(body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    let status = response.status();
    let bytes = to_bytes(response.into_body(), usize::MAX).await.unwrap();
    (status, serde_json::from_slice(&bytes).unwrap())
}

async fn utc_day(pool: &PgPool, offset: i32) -> String {
    sqlx::query_scalar("SELECT ((statement_timestamp() AT TIME ZONE 'UTC')::date + $1)::text")
        .bind(offset)
        .fetch_one(pool)
        .await
        .unwrap()
}

fn find_control<'a>(page: &'a Value, id: &str) -> &'a Value {
    page["controls"]
        .as_array()
        .unwrap()
        .iter()
        .find(|control| control["id"] == id)
        .unwrap_or_else(|| panic!("control {id} missing from register: {page}"))
}

async fn read_current_from_revisions(app: &Router, cookie: &str, control_id: &str) -> Value {
    let (status, page) = call(
        app,
        &format!("{CONTROLS}/{control_id}/revisions"),
        Some(cookie),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{page}");
    page["revisions"][0].clone()
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn retiring_a_control_enforces_roles_keeps_history_and_leaves_default_queues() {
    let pool = database().await;
    let app = router(&pool);
    let workspace = access::random_token().unwrap();
    let foreign_workspace = access::random_token().unwrap();
    let operator = sign_in(&pool, &app, &workspace, "operator", Role::Operator).await;
    let (status, _) = call(&webhook_app(&pool), "/api/notifications/destinations", Some(&operator),
        Some(json!({"name":"Lifecycle","kind":"webhook","url":"https://hooks.example/changes","events":[],"recordEvents":["control.updated"]}))).await;
    assert_eq!(status, StatusCode::CREATED);
    let control_owner = sign_in_presets(
        &pool,
        &app,
        &workspace,
        "owner-only",
        &[Preset::ControlOwner],
    )
    .await;
    let reviewer = sign_in(&pool, &app, &workspace, "reviewer", Role::Reviewer).await;
    let participant = sign_in(&pool, &app, &workspace, "participant", Role::Participant).await;
    let foreign = sign_in(&pool, &app, &foreign_workspace, "operator", Role::Operator).await;

    let yesterday = utc_day(&pool, -1).await;
    let (status, created) = call(
        &app,
        CONTROLS,
        Some(&operator),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "ctrl-retire",
            "title": "Legacy fax security",
            "objective": "Secure physical fax line.",
            "scope": "Office",
            "ownerMemberId": "operator",
            "applicability": "applicable",
            "nextReviewOn": yesterday
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let id = created["control"]["id"].as_str().unwrap().to_owned();
    let retire_path = format!("{CONTROLS}/{id}/retire");

    // Before retirement: appears in default register, My work overdue, and Needs attention.
    let (_, register) = call(&app, CONTROLS, Some(&operator), None).await;
    assert!(
        register["controls"]
            .as_array()
            .unwrap()
            .iter()
            .any(|c| c["id"] == id)
    );
    let (_, my_work) = call(&app, "/api/my-work", Some(&operator), None).await;
    assert!(
        my_work["groups"]["overdue"]["items"]
            .as_array()
            .unwrap()
            .iter()
            .any(|item| item["kind"] == "control_review" && item["id"] == id)
    );
    let (_, attention) = call(
        &app,
        "/api/workspace/readiness/needs-attention",
        Some(&operator),
        None,
    )
    .await;
    assert!(
        attention["groups"]["overdueReviews"]["rows"]
            .as_array()
            .unwrap()
            .iter()
            .any(|row| row["id"] == id)
    );

    let retire_body = json!({
        "workspaceId": workspace,
        "memberId": "operator",
        "requestId": "retire-req-1",
        "reason": "Fax line decommissioned."
    });

    // Authorization & tenant boundaries.
    assert_eq!(
        call(&app, &retire_path, None, Some(retire_body.clone())).await,
        (
            StatusCode::UNAUTHORIZED,
            json!({"error": "sign_in_required"})
        )
    );
    let wrong_role = (StatusCode::FORBIDDEN, json!({"error": "role_not_allowed"}));
    for cookie in [&control_owner, &reviewer, &participant] {
        assert_eq!(
            call(&app, &retire_path, Some(cookie), Some(retire_body.clone())).await,
            wrong_role
        );
    }
    let foreign_body = json!({
        "workspaceId": foreign_workspace,
        "memberId": "operator",
        "requestId": "retire-foreign",
        "reason": "Wrong tenant"
    });
    assert_eq!(
        call(&app, &retire_path, Some(&foreign), Some(foreign_body)).await,
        (StatusCode::NOT_FOUND, json!({"error": "not_found"}))
    );

    // Operator retires the control.
    let (status, retired) = call(
        &app,
        &retire_path,
        Some(&operator),
        Some(retire_body.clone()),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{retired}");
    assert_eq!(retired["control"]["health"]["state"], "retired");
    assert_eq!(
        retired["control"]["retirement"]["reason"],
        "Fax line decommissioned."
    );
    assert_eq!(
        retired["control"]["retirement"]["retiredBy"]["id"],
        "operator"
    );

    // Exact retry is idempotent (200 OK).
    let (status, retry) = call(
        &app,
        &retire_path,
        Some(&operator),
        Some(retire_body.clone()),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{retry}");
    assert_eq!(
        retry["control"]["retirement"],
        retired["control"]["retirement"]
    );

    // Same requestId with different reason is rejected.
    let mut bad_retry = retire_body.clone();
    bad_retry["reason"] = json!("Different reason.");
    assert_eq!(
        call(&app, &retire_path, Some(&operator), Some(bad_retry)).await,
        (StatusCode::CONFLICT, json!({"error": "request_id_reused"}))
    );

    // Retiring again with a new requestId returns 409 control_retired.
    let mut second_retire = retire_body.clone();
    second_retire["requestId"] = json!("retire-req-2");
    assert_eq!(
        call(&app, &retire_path, Some(&operator), Some(second_retire)).await,
        (StatusCode::CONFLICT, json!({"error": "control_retired"}))
    );

    let versions: Vec<i64> = sqlx::query_scalar(
        "SELECT (message->>'version')::bigint FROM notification_deliveries
         WHERE workspace_id=$1 AND event='control.updated' AND message->>'id'=$2 ORDER BY id",
    )
    .bind(&workspace)
    .bind(&id)
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(versions, [2]);

    // Leaves default register, My work, and Needs attention; stays readable with includeRetired=true.
    let (_, register_after) = call(&app, CONTROLS, Some(&operator), None).await;
    assert!(
        !register_after["controls"]
            .as_array()
            .unwrap()
            .iter()
            .any(|c| c["id"] == id),
        "retired control must leave default register"
    );
    let (_, register_with_retired) = call(
        &app,
        &format!("{CONTROLS}?includeRetired=true"),
        Some(&operator),
        None,
    )
    .await;
    assert_eq!(
        find_control(&register_with_retired, &id)["health"]["state"],
        "retired"
    );
    let (_, my_work_after) = call(&app, "/api/my-work", Some(&operator), None).await;
    assert!(
        !my_work_after["groups"]["overdue"]["items"]
            .as_array()
            .unwrap()
            .iter()
            .any(|item| item["kind"] == "control_review" && item["id"] == id)
    );
    let (_, attention_after) = call(
        &app,
        "/api/workspace/readiness/needs-attention",
        Some(&operator),
        None,
    )
    .await;
    assert!(
        !attention_after["groups"]["overdueReviews"]["rows"]
            .as_array()
            .unwrap()
            .iter()
            .any(|row| row["id"] == id)
    );

    // History remains readable with retirement metadata, and Activity records control_retired.
    let history_entry = read_current_from_revisions(&app, &operator, &id).await;
    assert_eq!(history_entry["health"]["state"], "retired");
    assert_eq!(
        history_entry["retirement"]["reason"],
        "Fax line decommissioned."
    );
    let (status, activity) = call(
        &app,
        &format!("/api/workspace/activity?recordType=control&recordId={id}"),
        Some(&operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{activity}");
    assert!(
        activity["events"]
            .as_array()
            .unwrap()
            .iter()
            .any(|event| event["kind"] == "control_retired"),
        "expected control_retired in activity: {activity}"
    );

    // Further writes on the retired control return 409 control_retired.
    let (status, body) = call(
        &app,
        &format!("{CONTROLS}/{id}/revisions"),
        Some(&operator),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "rev-after-retire",
            "expectedRevision": 1,
            "title": "Edited after retire",
            "objective": "Should fail.",
            "scope": "Office",
            "ownerMemberId": "operator",
            "applicability": "applicable",
            "nextReviewOn": yesterday
        })),
    )
    .await;
    assert_eq!(
        (status, body),
        (StatusCode::CONFLICT, json!({"error": "control_retired"}))
    );

    let (status, body) = put(
        &app,
        &format!("{CONTROLS}/{id}/review-interval"),
        &operator,
        json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "intervalMonths": 6
        }),
    )
    .await;
    assert_eq!(
        (status, body),
        (StatusCode::CONFLICT, json!({"error": "control_retired"}))
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL"]
async fn retiring_control_clears_scope_open_work_blocks_risk_treatment_and_iso_traceability() {
    let pool = database().await;
    let app = router(&pool);
    let workspace = access::random_token().unwrap();
    let operator = sign_in(&pool, &app, &workspace, "operator", Role::Operator).await;
    let tomorrow = utc_day(&pool, 1).await;
    let next_year = utc_day(&pool, 365).await;

    // Activate ISO 27001 so `/api/iso-27001/readiness` returns live traceability.
    let (status, act) = call(
        &app,
        "/api/framework-packs/shipped/iso-iec-27001/2022/activation",
        Some(&operator),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "act-iso-595-14",
            "active": true
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{act}");

    // Create two controls: C1 will be linked to scope + risk before retiring; C2 will be retired
    // before attempting to attach it as a risk-treatment control.
    let (status, c1_created) = call(
        &app,
        CONTROLS,
        Some(&operator),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "ctrl-595-14-1",
            "title": "Legacy firewall rule review",
            "objective": "Review legacy firewall rules.",
            "scope": "Legacy perimeter",
            "ownerMemberId": "operator",
            "applicability": "applicable",
            "nextReviewOn": next_year
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{c1_created}");
    let c1_id = c1_created["control"]["id"].as_str().unwrap().to_owned();

    let (status, c2_created) = call(
        &app,
        CONTROLS,
        Some(&operator),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "ctrl-595-14-2",
            "title": "Decommissioned VPN check",
            "objective": "Verify legacy VPN gateway.",
            "scope": "Legacy VPN",
            "ownerMemberId": "operator",
            "applicability": "applicable",
            "nextReviewOn": next_year
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{c2_created}");
    let c2_id = c2_created["control"]["id"].as_str().unwrap().to_owned();

    // 1. Scope entry linked to C1 with an open evidence request.
    let (status, scope_created) = call(
        &app,
        "/api/program/scope",
        Some(&operator),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "scope-595-14",
            "kind": "system",
            "name": "Legacy Edge",
            "description": "Legacy perimeter gateway."
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{scope_created}");
    let scope_id = scope_created["entry"]["id"].as_str().unwrap().to_owned();

    let (status, linked_scope) = call(
        &app,
        &format!("{CONTROLS}/{c1_id}/scope-links"),
        Some(&operator),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "expectedRevision": 1,
            "scopeEntryId": scope_id
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{linked_scope}");

    let (status, ev_req) = call(
        &app,
        &format!("{CONTROLS}/{c1_id}/evidence-requests"),
        Some(&operator),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "ev-req-595-14",
            "expectedRevision": 1,
            "assigneeMemberId": "operator",
            "prompt": "Provide firewall rule export.",
            "dueOn": tomorrow
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{ev_req}");

    let (status, open_before) = call(
        &app,
        &format!("/api/program/scope/{scope_id}/open-work"),
        Some(&operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{open_before}");
    assert_eq!(open_before["openEvidenceRequests"], 1, "{open_before}");
    assert_eq!(
        open_before["evidenceRequests"].as_array().unwrap().len(),
        1,
        "{open_before}"
    );

    // 2. Mitigate risk linked to C1 as a treatment control.
    let (status, risk_created) = call(
        &app,
        "/api/program/risks",
        Some(&operator),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "risk-595-14",
            "title": "Unrestricted ingress traffic",
            "riskStatement": "Open perimeter ports could expose internal services.",
            "ownerMemberId": "operator",
            "likelihood": "high",
            "impact": "high",
            "treatment": {
                "strategy": "mitigate",
                "rationale": "Review firewall rules regularly."
            }
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{risk_created}");
    let risk_id = risk_created["risk"]["id"].as_str().unwrap().to_owned();

    let (status, attached) = call(
        &app,
        &format!("/api/program/risks/{risk_id}/treatment-controls"),
        Some(&operator),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "expectedRiskRevision": 1,
            "controlId": c1_id,
            "controlRevision": 1
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{attached}");

    // Before retirement: ISO 27001 traceability lists C1 as an active mitigating control.
    let (status, iso_before) = call(&app, "/api/iso-27001/readiness", Some(&operator), None).await;
    assert_eq!(status, StatusCode::OK, "{iso_before}");
    let row_before = iso_before["traceability"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["riskId"] == risk_id)
        .expect("risk traceability row before retirement");
    assert_eq!(
        row_before["controls"].as_array().unwrap().len(),
        1,
        "{row_before}"
    );
    assert_eq!(row_before["controls"][0]["controlId"], c1_id);
    assert!(
        !row_before["traceGaps"]
            .as_array()
            .unwrap()
            .iter()
            .any(|g| g == "no_linked_control"),
        "{row_before}"
    );

    // Retire both C1 and C2.
    for (cid, req_id) in [(&c1_id, "retire-595-14-1"), (&c2_id, "retire-595-14-2")] {
        let (status, retired) = call(
            &app,
            &format!("{CONTROLS}/{cid}/retire"),
            Some(&operator),
            Some(json!({
                "workspaceId": workspace,
                "memberId": "operator",
                "requestId": req_id,
                "reason": "System decommissioned."
            })),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{retired}");
    }

    // (a) Scope open-work drops the retired control's open evidence request.
    let (status, open_after) = call(
        &app,
        &format!("/api/program/scope/{scope_id}/open-work"),
        Some(&operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{open_after}");
    assert_eq!(
        open_after["openEvidenceRequests"], 0,
        "retired control requests must not count in scope open-work: {open_after}"
    );
    assert_eq!(
        open_after["evidenceRequests"].as_array().unwrap().len(),
        0,
        "retired control requests must not appear in scope open-work: {open_after}"
    );

    // (b) Risk-treatment attachment rejects retired controls with 409 control_retired (fresh and replay).
    for cid in [&c2_id, &c1_id] {
        let (status, refused) = call(
            &app,
            &format!("/api/program/risks/{risk_id}/treatment-controls"),
            Some(&operator),
            Some(json!({
                "workspaceId": workspace,
                "memberId": "operator",
                "expectedRiskRevision": 1,
                "controlId": cid,
                "controlRevision": 1
            })),
        )
        .await;
        assert_eq!(
            status,
            StatusCode::CONFLICT,
            "attaching retired control {cid} must return 409: {refused}"
        );
        assert_eq!(refused["error"], "control_retired", "{refused}");
    }

    // (c) Default controls list (backing the risk-treatment control picker) hides both retired controls.
    let (status, picker_list) = call(&app, CONTROLS, Some(&operator), None).await;
    assert_eq!(status, StatusCode::OK, "{picker_list}");
    assert!(
        picker_list["controls"].as_array().unwrap().is_empty(),
        "default control picker query must hide retired controls: {picker_list}"
    );

    // (d) ISO 27001 traceability no longer counts C1 as active and flags no_linked_control.
    let (status, iso_after) = call(&app, "/api/iso-27001/readiness", Some(&operator), None).await;
    assert_eq!(status, StatusCode::OK, "{iso_after}");
    let row_after = iso_after["traceability"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["riskId"] == risk_id)
        .expect("risk traceability row after retirement");
    assert!(
        row_after["controls"].as_array().unwrap().is_empty(),
        "retired control must not appear as active in ISO traceability: {row_after}"
    );
    assert!(
        row_after["traceGaps"]
            .as_array()
            .unwrap()
            .iter()
            .any(|g| g == "no_linked_control"),
        "risk whose only treatment control retired must report no_linked_control: {row_after}"
    );
}
