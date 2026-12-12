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

async fn delete(app: &Router, path: &str, cookie: Option<&str>) -> (StatusCode, Value) {
    let mut request = Request::delete(path).header(header::ORIGIN, ORIGIN);
    if let Some(cookie) = cookie {
        request = request.header(header::COOKIE, cookie);
    }
    let response = app
        .clone()
        .oneshot(request.body(Body::empty()).unwrap())
        .await
        .unwrap();
    let status = response.status();
    let bytes = to_bytes(response.into_body(), usize::MAX).await.unwrap();
    (status, serde_json::from_slice(&bytes).unwrap())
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

async fn attach_check(
    pool: &PgPool,
    app: &Router,
    workspace: &str,
    cookie: &str,
    control_id: &str,
    check_id: &str,
    check_status: &str,
) {
    sqlx::query(
        "INSERT INTO checks (workspace_id, id, title, description, repository, checked_at, status, rule)
         VALUES ($1, $2, $3, 'Synthetic check', 'fixture/repo', statement_timestamp(), $4::check_status, 'github.change-approval@1')",
    )
    .bind(workspace)
    .bind(check_id)
    .bind(format!("Check {check_status}"))
    .bind(check_status)
    .execute(pool)
    .await
    .unwrap();
    let (status, review) = call(
        app,
        &format!("/api/checks/{check_id}/review"),
        Some(cookie),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{review}");
    let digest = review["evidenceRevisionDigest"].as_str().unwrap();
    let (status, attached) = call(
        app,
        &format!("{CONTROLS}/{control_id}/evidence-links"),
        Some(cookie),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "expectedRevision": 1,
            "checkId": check_id,
            "evidenceRevisionDigest": digest
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{attached}");
}

async fn record_manual_evidence(
    app: &Router,
    workspace: &str,
    cookie: &str,
    control_id: &str,
    request_id: &str,
    evidence_on: &str,
) {
    let (status, body) = call(
        app,
        &format!("{CONTROLS}/{control_id}/manual-evidence"),
        Some(cookie),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": request_id,
            "expectedRevision": 1,
            "title": "Signed custody log",
            "documentReference": "custody-log-2026.pdf",
            "documentDigest": format!("sha256:{}", "a".repeat(64)),
            "evidenceOn": evidence_on
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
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
async fn control_health_reflects_checks_required_items_connector_and_needs_work() {
    let pool = database().await;
    let app = router(&pool);
    let workspace = access::random_token().unwrap();
    let operator = sign_in(&pool, &app, &workspace, "operator", Role::Operator).await;
    let today = utc_day(&pool, 0).await;
    let next_year = utc_day(&pool, 365).await;

    // 1. Check outcomes: a failed or insufficient check never reads Current.
    let (status, created) = call(
        &app,
        CONTROLS,
        Some(&operator),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "ctrl-checks",
            "title": "Change approval",
            "objective": "Require independent review.",
            "scope": "Production",
            "ownerMemberId": "operator",
            "applicability": "applicable",
            "nextReviewOn": next_year
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let checks_id = created["control"]["id"].as_str().unwrap().to_owned();
    assert_eq!(created["control"]["health"]["state"], "never_provided");

    record_manual_evidence(&app, &workspace, &operator, &checks_id, "man-1", &today).await;
    let passed_check = format!("chk-pass-{}", "1".repeat(60));
    attach_check(
        &pool,
        &app,
        &workspace,
        &operator,
        &checks_id,
        &passed_check,
        "passed",
    )
    .await;
    let current = read_current_from_revisions(&app, &operator, &checks_id).await;
    assert_eq!(current["health"]["state"], "current");
    assert_eq!(current["health"]["passedChecks"], 1);
    assert_eq!(current["health"]["latestCheckResult"], "passed");

    let insuff_check = format!("chk-insuff-{}", "2".repeat(58));
    attach_check(
        &pool,
        &app,
        &workspace,
        &operator,
        &checks_id,
        &insuff_check,
        "insufficient_evidence",
    )
    .await;
    let current = read_current_from_revisions(&app, &operator, &checks_id).await;
    assert_eq!(current["freshness"]["state"], "current");
    assert_eq!(current["health"]["state"], "check_insufficient");
    assert_eq!(current["health"]["insufficientChecks"], 1);

    let failed_check = format!("chk-fail-{}", "3".repeat(60));
    attach_check(
        &pool,
        &app,
        &workspace,
        &operator,
        &checks_id,
        &failed_check,
        "failed",
    )
    .await;
    let current = read_current_from_revisions(&app, &operator, &checks_id).await;
    assert_eq!(current["freshness"]["state"], "current");
    assert_eq!(current["health"]["state"], "check_failed");
    assert_eq!(current["health"]["failedChecks"], 1);

    // Register and header must report identical health.
    let (status, register) = call(&app, CONTROLS, Some(&operator), None).await;
    assert_eq!(status, StatusCode::OK, "{register}");
    assert_eq!(
        find_control(&register, &checks_id)["health"],
        current["health"]
    );

    // 2. Missing required evidence item prevents Current.
    let (status, created) = call(
        &app,
        CONTROLS,
        Some(&operator),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "ctrl-items",
            "title": "Access reviews",
            "objective": "Review privileged access.",
            "scope": "Production",
            "ownerMemberId": "operator",
            "applicability": "applicable",
            "nextReviewOn": next_year
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let items_id = created["control"]["id"].as_str().unwrap().to_owned();
    record_manual_evidence(&app, &workspace, &operator, &items_id, "man-2", &today).await;
    assert_eq!(
        read_current_from_revisions(&app, &operator, &items_id).await["health"]["state"],
        "current"
    );
    let (status, added_item) = call(
        &app,
        &format!("{CONTROLS}/{items_id}/evidence-items"),
        Some(&operator),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "req-item-1",
            "name": "Quarterly access list",
            "description": "Signed export of production roles.",
            "type": "document",
            "cadence": "kept_current",
            "interval": null,
            "providingRole": "IT",
            "need": "required",
            "requiredWhen": null,
            "rule": null
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{added_item}");
    let current = read_current_from_revisions(&app, &operator, &items_id).await;
    assert_eq!(current["freshness"]["state"], "current");
    assert_eq!(current["health"]["state"], "required_items_missing");
    assert_eq!(current["health"]["missingRequiredItems"], 1);
    assert_eq!(current["health"]["totalRequiredItems"], 1);

    // 3. Disconnected automated source connector prevents Current.
    let (status, created) = call(
        &app,
        CONTROLS,
        Some(&operator),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "ctrl-automated",
            "title": "PR review rule",
            "objective": "Require independent PR review.",
            "scope": "GitHub repos",
            "ownerMemberId": "operator",
            "applicability": "applicable",
            "nextReviewOn": next_year,
            "evidenceCadence": "continuous_automated",
            "automatedRule": "github.change-approval@1"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let auto_id = created["control"]["id"].as_str().unwrap().to_owned();
    record_manual_evidence(&app, &workspace, &operator, &auto_id, "man-3", &today).await;
    let current = read_current_from_revisions(&app, &operator, &auto_id).await;
    assert_eq!(current["freshness"]["state"], "current");
    assert_eq!(current["health"]["state"], "source_disconnected");
    assert_eq!(current["health"]["sourceProvider"], "github");
    assert_eq!(current["health"]["sourceDisconnected"], true);
    assert_eq!(current["health"]["sourceExplicitlyDisconnected"], false);

    // Once GitHub is verified in connector_health_events, health becomes current.
    sqlx::query(
        "INSERT INTO connector_health_events (workspace_id, provider, state)
         VALUES ($1, 'github', 'verified')",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();
    let current = read_current_from_revisions(&app, &operator, &auto_id).await;
    assert_eq!(current["health"]["state"], "current");
    assert_eq!(current["health"]["sourceDisconnected"], false);

    // Explicitly disconnecting GitHub in connector_inventory immediately drops health back.
    sqlx::query(
        "INSERT INTO connector_inventory (workspace_id, provider, resources, updated_by_member_id, disconnected_by_member_id, disconnected_at)
         VALUES ($1, 'github', '{}'::text[], 'operator', 'operator', statement_timestamp())",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();
    let current = read_current_from_revisions(&app, &operator, &auto_id).await;
    assert_eq!(current["health"]["state"], "source_disconnected");
    assert_eq!(current["health"]["sourceExplicitlyDisconnected"], true);

    // 4. A "needs_work" review with open remediation prevents Current until closed.
    let (status, created) = call(
        &app,
        CONTROLS,
        Some(&operator),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "ctrl-review",
            "title": "Backup verification",
            "objective": "Verify backups restore cleanly.",
            "scope": "Databases",
            "ownerMemberId": "operator",
            "applicability": "applicable",
            "nextReviewOn": next_year
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let review_id = created["control"]["id"].as_str().unwrap().to_owned();
    record_manual_evidence(&app, &workspace, &operator, &review_id, "man-4", &today).await;
    assert_eq!(
        read_current_from_revisions(&app, &operator, &review_id).await["health"]["state"],
        "current"
    );
    let (status, reviewed) = call(
        &app,
        &format!("{CONTROLS}/{review_id}/reviews"),
        Some(&operator),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "rev-needs-work",
            "expectedRevision": 1,
            "outcome": "needs_work",
            "note": "Restore drill log is incomplete.",
            "remediation": {
                "ownerMemberId": "operator",
                "severity": "high"
            }
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{reviewed}");
    let task_id = reviewed["review"]["remediationTaskId"]
        .as_str()
        .unwrap()
        .parse::<i64>()
        .unwrap();
    let current = read_current_from_revisions(&app, &operator, &review_id).await;
    assert_eq!(current["freshness"]["state"], "current");
    assert_eq!(current["health"]["state"], "needs_work");
    assert_eq!(current["health"]["openRemediationCount"], 1);
    assert!(current["health"]["openRemediationDueOn"].is_string());

    // Closing (verifying) the remediation clears NeedsWork back to Current.
    sqlx::query(
        "UPDATE remediation_tasks
         SET verified_at = statement_timestamp(), verified_by = 'operator',
             closure_note = 'Verified clean restore.'
         WHERE workspace_id = $1 AND id = $2",
    )
    .bind(&workspace)
    .bind(task_id)
    .execute(&pool)
    .await
    .unwrap();
    let current = read_current_from_revisions(&app, &operator, &review_id).await;
    assert_eq!(current["health"]["state"], "current");
    assert_eq!(current["health"]["openRemediationCount"], 0);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn retiring_a_control_enforces_roles_keeps_history_and_leaves_default_queues() {
    let pool = database().await;
    let app = router(&pool);
    let workspace = access::random_token().unwrap();
    let foreign_workspace = access::random_token().unwrap();
    let operator = sign_in(&pool, &app, &workspace, "operator", Role::Operator).await;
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
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn mapping_removal_period_prompt_and_periodic_item_interval_inheritance() {
    let pool = database().await;
    let app = router(&pool);
    let workspace = access::random_token().unwrap();
    let foreign_workspace = access::random_token().unwrap();
    let operator = sign_in(&pool, &app, &workspace, "operator", Role::Operator).await;
    let reviewer = sign_in(&pool, &app, &workspace, "reviewer", Role::Reviewer).await;
    let foreign = sign_in(&pool, &app, &foreign_workspace, "operator", Role::Operator).await;
    let today = utc_day(&pool, 0).await;
    let next_year = utc_day(&pool, 365).await;

    // Periodic quarterly control with a long objective to verify C4-20 and C4-22.
    let long_objective = "Corporate mail domains publish and enforce SPF, DKIM and DMARC records across every active and parked domain with strict monitoring.";
    let (status, created) = call(
        &app,
        CONTROLS,
        Some(&operator),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "ctrl-periodic",
            "title": "Email domain authentication",
            "objective": long_objective,
            "scope": "Mail domains",
            "ownerMemberId": "operator",
            "applicability": "applicable",
            "nextReviewOn": next_year,
            "evidenceCadence": "periodic_manual",
            "evidenceInterval": "quarterly"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let id = created["control"]["id"].as_str().unwrap().to_owned();

    // 1. External reference attach + DELETE removal with role & workspace boundaries.
    let (status, attached_ref) = call(
        &app,
        &format!("{CONTROLS}/{id}/framework-references"),
        Some(&operator),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "expectedRevision": 1,
            "framework": "nist_csf",
            "edition": "2.0",
            "referenceCode": "PR.AA-01"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{attached_ref}");
    let ref_id = attached_ref["reference"]["id"].as_str().unwrap().to_owned();
    let ref_del_path = format!("{CONTROLS}/{id}/framework-references/{ref_id}");
    assert_eq!(
        delete(&app, &ref_del_path, Some(&reviewer)).await,
        (StatusCode::FORBIDDEN, json!({"error": "role_not_allowed"}))
    );
    assert_eq!(
        delete(&app, &ref_del_path, Some(&foreign)).await,
        (StatusCode::NOT_FOUND, json!({"error": "not_found"}))
    );
    let (status, removed_ref) = delete(&app, &ref_del_path, Some(&operator)).await;
    assert_eq!(status, StatusCode::OK, "{removed_ref}");
    assert_eq!(removed_ref["reference"]["id"], ref_id);
    let (_, refs_after) = call(
        &app,
        &format!("{CONTROLS}/{id}/framework-references"),
        Some(&operator),
        None,
    )
    .await;
    assert_eq!(refs_after["references"].as_array().unwrap().len(), 0);

    // 2. Scope link attach + DELETE unassign with role & workspace boundaries.
    let (status, scope_created) = call(
        &app,
        "/api/program/scope",
        Some(&operator),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "scope-mail",
            "kind": "system",
            "name": "Corporate Mail",
            "description": "Email gateway and DNS."
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{scope_created}");
    let scope_id = scope_created["entry"]["id"].as_str().unwrap().to_owned();
    let (status, attached_scope) = call(
        &app,
        &format!("{CONTROLS}/{id}/scope-links"),
        Some(&operator),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "expectedRevision": 1,
            "scopeEntryId": scope_id
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{attached_scope}");
    let link_id = attached_scope["link"]["id"].as_str().unwrap().to_owned();
    let scope_del_path = format!("{CONTROLS}/{id}/scope-links/{link_id}");
    assert_eq!(
        delete(&app, &scope_del_path, Some(&reviewer)).await,
        (StatusCode::FORBIDDEN, json!({"error": "role_not_allowed"}))
    );
    assert_eq!(
        delete(&app, &scope_del_path, Some(&foreign)).await,
        (StatusCode::NOT_FOUND, json!({"error": "not_found"}))
    );
    let (status, removed_scope) = delete(&app, &scope_del_path, Some(&operator)).await;
    assert_eq!(status, StatusCode::OK, "{removed_scope}");
    assert_eq!(removed_scope["link"]["id"], link_id);
    let (_, links_after) = call(
        &app,
        &format!("{CONTROLS}/{id}/scope-links"),
        Some(&operator),
        None,
    )
    .await;
    assert_eq!(links_after["links"].as_array().unwrap().len(), 0);

    // 3. Auto-generated period request uses concise period title instead of objective (C4-20).
    let (status, periods_page) = call(
        &app,
        &format!("{CONTROLS}/{id}/evidence-periods"),
        Some(&operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{periods_page}");
    let period_start = periods_page["periods"][0]["start"].as_str().unwrap();
    let (status, period_req) = call(
        &app,
        &format!("{CONTROLS}/{id}/evidence-periods"),
        Some(&operator),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "req-period-1",
            "expectedRevision": 1,
            "periodStart": period_start
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{period_req}");
    let (_, reqs_page) = call(
        &app,
        &format!("{CONTROLS}/{id}/evidence-requests"),
        Some(&operator),
        None,
    )
    .await;
    let prompt = reqs_page["requests"][0]["prompt"].as_str().unwrap();
    assert!(
        prompt.starts_with("Evidence for Q"),
        "expected concise quarterly period prompt, got: {prompt}"
    );
    assert_ne!(prompt, long_objective);

    // 4. Periodic evidence item with interval: null inherits the control's quarterly interval (C4-22).
    let (status, item_resp) = call(
        &app,
        &format!("{CONTROLS}/{id}/evidence-items"),
        Some(&operator),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "periodic-item-1",
            "name": "Quarterly DMARC review",
            "description": "Aggregate report summary.",
            "type": "recurring",
            "cadence": "periodic",
            "interval": null,
            "providingRole": "Security",
            "need": "required",
            "requiredWhen": null,
            "rule": null
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{item_resp}");
    let item_id = item_resp["item"]["id"].as_str().unwrap().to_owned();
    let passed_check = format!("chk-dmarc-{}", "4".repeat(59));
    attach_check(
        &pool,
        &app,
        &workspace,
        &operator,
        &id,
        &passed_check,
        "passed",
    )
    .await;
    let (_, check_review) = call(
        &app,
        &format!("/api/checks/{passed_check}/review"),
        Some(&operator),
        None,
    )
    .await;
    let check_digest = check_review["evidenceRevisionDigest"].as_str().unwrap();
    let (status, linked) = call(
        &app,
        &format!("{CONTROLS}/{id}/evidence-items/{item_id}/checks"),
        Some(&operator),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "link-chk-1",
            "checkId": passed_check,
            "evidenceRevisionDigest": check_digest
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{linked}");
    assert_eq!(linked["item"]["state"], "current");
    assert!(
        linked["item"]["dueOn"].is_string(),
        "periodic item with null interval should inherit control quarterly interval and compute dueOn (today={today}): {linked}"
    );
}
