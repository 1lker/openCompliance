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

    // Deleting an external reference or scope link records control-scoped workspace activity (595-11).
    let (status, activity) = call(
        &app,
        &format!("/api/workspace/activity?recordType=control&recordId={id}"),
        Some(&operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{activity}");
    let event_kinds: Vec<&str> = activity["events"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|e| e["kind"].as_str())
        .collect();
    assert!(
        event_kinds.contains(&"framework_requirement_unmapped"),
        "expected framework_requirement_unmapped in control activity: {event_kinds:?}"
    );
    assert!(
        event_kinds.contains(&"control_scope_unlinked"),
        "expected control_scope_unlinked in control activity: {event_kinds:?}"
    );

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

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn retiring_mapped_control_drops_framework_coverage_instead_of_not_applicable() {
    let pool = database().await;
    let app = router(&pool);
    let workspace = access::random_token().unwrap();
    let operator = sign_in(&pool, &app, &workspace, "operator", Role::Operator).await;
    let today = utc_day(&pool, 0).await;
    let next_year = utc_day(&pool, 365).await;
    let soc2 = "/api/framework-packs/shipped/aicpa-soc2-security/2017";

    let (status, act) = call(
        &app,
        &format!("{soc2}/activation"),
        Some(&operator),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "act-soc2",
            "active": true
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{act}");

    // Control A: active passing control mapped to CC1.1 (no extra required policy).
    let (status, ctrl_a) = call(
        &app,
        CONTROLS,
        Some(&operator),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "ctrl-a",
            "title": "Change control A",
            "objective": "Approve changes.",
            "scope": "Production",
            "ownerMemberId": "operator",
            "applicability": "applicable",
            "nextReviewOn": next_year
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{ctrl_a}");
    let id_a = ctrl_a["control"]["id"].as_str().unwrap().to_owned();
    record_manual_evidence(&app, &workspace, &operator, &id_a, "man-a", &today).await;

    // Control B: active failing automated control mapped to CC6.1 (plus free-text SOC 2 citation).
    let (status, ctrl_b) = call(
        &app,
        CONTROLS,
        Some(&operator),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "ctrl-b",
            "title": "Access control B",
            "objective": "Restrict production access.",
            "scope": "Production",
            "ownerMemberId": "operator",
            "applicability": "applicable",
            "nextReviewOn": next_year,
            "evidenceCadence": "continuous_automated",
            "automatedRule": "github.change-approval@1"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{ctrl_b}");
    let id_b = ctrl_b["control"]["id"].as_str().unwrap().to_owned();

    for (req_id, identifier, ctrl_id) in [
        ("map-a", "CC1.1", id_a.as_str()),
        ("map-b", "CC6.1", id_b.as_str()),
    ] {
        let (status, mapped) = call(
            &app,
            &format!("{soc2}/mappings"),
            Some(&operator),
            Some(json!({
                "workspaceId": workspace,
                "memberId": "operator",
                "requestId": req_id,
                "requirementIdentifier": identifier,
                "controlId": ctrl_id
            })),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{mapped}");
    }
    let (status, cited) = call(
        &app,
        &format!("{CONTROLS}/{id_b}/framework-references"),
        Some(&operator),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "expectedRevision": 1,
            "framework": "soc2",
            "edition": "2017",
            "referenceCode": "CC6.2"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{cited}");

    let (status, before_readiness) =
        call(&app, &format!("{soc2}/readiness"), Some(&operator), None).await;
    assert_eq!(status, StatusCode::OK, "{before_readiness}");
    let before_na = before_readiness["readiness"]["figure"]["notApplicable"]
        .as_i64()
        .unwrap();
    let before_met = before_readiness["readiness"]["figure"]["met"]
        .as_i64()
        .unwrap();
    assert_eq!(before_met, 1);

    // Before retirement, GapView lists Control B under CC6.1, unmappedCitations has Control B, and control-tests has it.
    let (status, before_gaps) =
        call(&app, &format!("{soc2}/requirements"), Some(&operator), None).await;
    assert_eq!(status, StatusCode::OK, "{before_gaps}");
    let cc6_before = before_gaps["requirements"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["identifier"] == "CC6.1")
        .unwrap();
    assert_eq!(cc6_before["state"], "mapped");
    assert_eq!(cc6_before["controls"].as_array().unwrap().len(), 1);
    assert!(
        before_gaps["unmappedCitations"]
            .as_array()
            .unwrap()
            .iter()
            .any(|c| c["controlId"] == id_b),
        "expected Control B in unmappedCitations before retire: {before_gaps}"
    );
    let (status, before_tests) = call(
        &app,
        &format!("{soc2}/requirements/CC6.1/control-tests"),
        Some(&operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{before_tests}");
    assert!(
        !before_tests["tests"].as_array().unwrap().is_empty(),
        "expected Control B automated rule in control-tests before retire: {before_tests}"
    );

    // Retire Control B.
    let (status, retired) = call(
        &app,
        &format!("{CONTROLS}/{id_b}/retire"),
        Some(&operator),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "retire-b",
            "reason": "Replaced by centralized IAM."
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{retired}");

    // After retirement: CC6.1 MUST stay not_met (never NotApplicable), with retiredControlCount = 1.
    let (status, after_readiness) =
        call(&app, &format!("{soc2}/readiness"), Some(&operator), None).await;
    assert_eq!(status, StatusCode::OK, "{after_readiness}");
    assert_eq!(
        after_readiness["readiness"]["figure"]["notApplicable"]
            .as_i64()
            .unwrap(),
        before_na,
        "retiring the only mapped control must not mark requirement NotApplicable: {after_readiness}"
    );
    assert_eq!(
        after_readiness["readiness"]["figure"]["met"]
            .as_i64()
            .unwrap(),
        before_met
    );
    let cc6_gap = after_readiness["readiness"]["requirements"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["identifier"] == "CC6.1")
        .expect("CC6.1 must remain in unmet requirements after retiring its only mapped control");
    assert_eq!(cc6_gap["state"], "not_met");
    assert_eq!(cc6_gap["retiredControlCount"], 1);

    // GapView flips CC6.1 to no_control with retiredControlCount = 1 and drops Control B from unmappedCitations & control-tests.
    let (status, after_gaps) =
        call(&app, &format!("{soc2}/requirements"), Some(&operator), None).await;
    assert_eq!(status, StatusCode::OK, "{after_gaps}");
    let cc6_after = after_gaps["requirements"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["identifier"] == "CC6.1")
        .unwrap();
    assert_eq!(cc6_after["state"], "no_control");
    assert!(cc6_after["controls"].as_array().unwrap().is_empty());
    assert_eq!(cc6_after["retiredControlCount"], 1);
    assert!(
        !after_gaps["unmappedCitations"]
            .as_array()
            .unwrap()
            .iter()
            .any(|c| c["controlId"] == id_b),
        "retired control must leave unmappedCitations: {after_gaps}"
    );
    let (status, after_tests) = call(
        &app,
        &format!("{soc2}/requirements/CC6.1/control-tests"),
        Some(&operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{after_tests}");
    assert!(
        after_tests["tests"].as_array().unwrap().is_empty(),
        "retired control must leave requirement control-tests: {after_tests}"
    );
    // The Frameworks list counts a requirement as mapped by the same rule as the requirements page:
    // a requirement whose only control is retired is not mapped.
    let (status, packs) = call(&app, "/api/framework-packs", Some(&operator), None).await;
    assert_eq!(status, StatusCode::OK, "{packs}");
    let listed = packs["packs"]
        .as_array()
        .unwrap()
        .iter()
        .find(|pack| pack["framework"] == "aicpa-soc2-security" && pack["edition"] == "2017")
        .unwrap();
    assert_eq!(
        listed["mappedRequirementCount"], after_gaps["counts"]["mapped"],
        "{listed}"
    );
    assert_eq!(
        listed["mappedRequirementCount"],
        after_gaps["pack"]["mappedRequirementCount"]
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn retiring_control_clears_work_queues_iso27001_and_caps_evidence_periods() {
    let pool = database().await;
    let app = router(&pool);
    let workspace = access::random_token().unwrap();
    let operator = sign_in(&pool, &app, &workspace, "operator", Role::Operator).await;
    let today = utc_day(&pool, 0).await;
    let next_year = utc_day(&pool, 365).await;
    let iso_pack = "/api/framework-packs/shipped/iso-iec-27001/2022";

    let (status, act) = call(
        &app,
        &format!("{iso_pack}/activation"),
        Some(&operator),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "act-iso",
            "active": true
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{act}");

    // Create a periodic monthly control backdated 120 days so multiple schedule periods exist.
    let (status, created) = call(
        &app,
        CONTROLS,
        Some(&operator),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "ctrl-queue-retire",
            "title": "Monthly legacy audit",
            "objective": "Verify legacy cluster monthly.",
            "scope": "Legacy cluster",
            "ownerMemberId": "operator",
            "applicability": "applicable",
            "nextReviewOn": next_year,
            "evidenceCadence": "periodic_manual",
            "evidenceInterval": "monthly"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let id = created["control"]["id"].as_str().unwrap().to_owned();
    let id_num: i64 = id.parse().unwrap();

    sqlx::query(
        "UPDATE program_controls SET created_at = statement_timestamp() - interval '120 days'
         WHERE workspace_id = $1 AND id = $2",
    )
    .bind(&workspace)
    .bind(id_num)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "UPDATE program_control_revisions SET revised_at = statement_timestamp() - interval '120 days'
         WHERE workspace_id = $1 AND control_id = $2",
    )
    .bind(&workspace)
    .bind(id_num)
    .execute(&pool)
    .await
    .unwrap();

    // Map to ISO 27001 Annex A.5.1.
    let (status, mapped) = call(
        &app,
        &format!("{iso_pack}/mappings"),
        Some(&operator),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "map-iso-a51",
            "requirementIdentifier": "A.5.1",
            "controlId": id
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{mapped}");

    // Open an overdue evidence request.
    let (status, req_created) = call(
        &app,
        &format!("{CONTROLS}/{id}/evidence-requests"),
        Some(&operator),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "ev-req-open",
            "expectedRevision": 1,
            "assigneeMemberId": "operator",
            "prompt": "Provide legacy cluster log.",
            "dueOn": today
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{req_created}");
    let ev_req_id = req_created["request"]["id"].as_str().unwrap().to_owned();
    let ev_req_num: i64 = ev_req_id.parse().unwrap();
    sqlx::query(
        "UPDATE control_evidence_requests SET due_on = (statement_timestamp() AT TIME ZONE 'UTC')::date - 5
         WHERE workspace_id = $1 AND id = $2",
    )
    .bind(&workspace)
    .bind(ev_req_num)
    .execute(&pool)
    .await
    .unwrap();

    // Open a needs_work control-review remediation task.
    let (status, reviewed) = call(
        &app,
        &format!("{CONTROLS}/{id}/reviews"),
        Some(&operator),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "rev-open-rem",
            "expectedRevision": 1,
            "outcome": "needs_work",
            "note": "Needs logging update.",
            "remediation": {
                "ownerMemberId": "operator",
                "severity": "high"
            }
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{reviewed}");
    let review_id = reviewed["review"]["id"].as_str().unwrap().to_owned();
    let rem_task_id = reviewed["review"]["remediationTaskId"]
        .as_str()
        .unwrap()
        .to_owned();
    let rem_task_num: i64 = rem_task_id.parse().unwrap();
    sqlx::query(
        "UPDATE remediation_tasks
            SET due_on = (statement_timestamp() AT TIME ZONE 'UTC')::date - 3,
                default_due_on = (statement_timestamp() AT TIME ZONE 'UTC')::date - 3
          WHERE workspace_id = $1 AND id = $2",
    )
    .bind(&workspace)
    .bind(rem_task_num)
    .execute(&pool)
    .await
    .unwrap();

    // Before retirement: visible in My work, Needs attention, overdue readiness, remediations, and ISO 27001 readiness.
    let (_, my_work_before) = call(&app, "/api/my-work", Some(&operator), None).await;
    let has_item = |payload: &Value, kind: &str, item_id: &str| {
        [
            "overdue", "dueToday", "dueSoon", "upcoming", "waiting", "noDate",
        ]
        .iter()
        .any(|group| {
            payload["groups"][group]["items"]
                .as_array()
                .unwrap()
                .iter()
                .any(|item| item["kind"] == kind && item["id"] == item_id)
        })
    };
    assert!(has_item(&my_work_before, "evidence_request", &ev_req_id));
    assert!(has_item(&my_work_before, "remediation_task", &rem_task_id));

    let (_, attention_before) = call(
        &app,
        "/api/workspace/readiness/needs-attention",
        Some(&operator),
        None,
    )
    .await;
    assert!(
        attention_before["groups"]["overdueRemediations"]["rows"]
            .as_array()
            .unwrap()
            .iter()
            .any(|row| row["id"] == rem_task_id),
        "expected overdue control_review remediation in Needs attention before retire: {attention_before}"
    );

    let (_, overdue_before) = call(
        &app,
        "/api/workspace/readiness/evidence-requests",
        Some(&operator),
        None,
    )
    .await;
    assert!(
        overdue_before["requests"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r["id"] == ev_req_id),
        "expected open overdue request before retire: {overdue_before}"
    );
    let (_, rems_before) = call(&app, "/api/remediations", Some(&operator), None).await;
    assert!(
        rems_before["tasks"]
            .as_array()
            .unwrap()
            .iter()
            .any(|t| t["id"] == rem_task_id),
        "expected open control_review remediation before retire: {rems_before}"
    );
    let iso_clause7_counts = |payload: &Value| -> (i64, i64) {
        let clause7 = payload["clauses"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["clause"] == "7")
            .expect("clause 7 present in ISO 27001 readiness");
        let controls_total = clause7["links"]
            .as_array()
            .unwrap()
            .iter()
            .find(|l| l["view"] == "controls")
            .unwrap()["count"]
            .as_i64()
            .unwrap();
        let controls_with_owner = clause7["metrics"]
            .as_array()
            .unwrap()
            .iter()
            .find(|m| m["key"] == "controls_with_owner")
            .unwrap()["count"]
            .as_i64()
            .unwrap();
        (controls_total, controls_with_owner)
    };
    let (status, iso_before) = call(&app, "/api/iso-27001/readiness", Some(&operator), None).await;
    assert_eq!(status, StatusCode::OK, "{iso_before}");
    assert_eq!(iso_clause7_counts(&iso_before), (1, 1));

    // Retire the control and backdate retired_at to 70 days ago to test period capping.
    let (status, retired) = call(
        &app,
        &format!("{CONTROLS}/{id}/retire"),
        Some(&operator),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "retire-queue-ctrl",
            "reason": "Legacy cluster decommissioned."
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{retired}");
    sqlx::query(
        "UPDATE program_controls SET retired_at = statement_timestamp() - interval '70 days'
         WHERE workspace_id = $1 AND id = $2",
    )
    .bind(&workspace)
    .bind(id_num)
    .execute(&pool)
    .await
    .unwrap();
    let retired_utc_day: String = sqlx::query_scalar(
        "SELECT (retired_at AT TIME ZONE 'UTC')::date::text FROM program_controls WHERE workspace_id = $1 AND id = $2",
    )
    .bind(&workspace)
    .bind(id_num)
    .fetch_one(&pool)
    .await
    .unwrap();

    // After retirement: gone from My work, Needs attention, overdue readiness, active remediations, and ISO 27001 active counts.
    let (_, my_work_after) = call(&app, "/api/my-work", Some(&operator), None).await;
    assert!(!has_item(&my_work_after, "evidence_request", &ev_req_id));
    assert!(!has_item(&my_work_after, "remediation_task", &rem_task_id));

    let (_, attention_after) = call(
        &app,
        "/api/workspace/readiness/needs-attention",
        Some(&operator),
        None,
    )
    .await;
    assert!(
        !attention_after["groups"]["overdueRemediations"]["rows"]
            .as_array()
            .unwrap()
            .iter()
            .any(|row| row["id"] == rem_task_id),
        "retired control remediation must leave Needs attention: {attention_after}"
    );

    let (_, overdue_after) = call(
        &app,
        "/api/workspace/readiness/evidence-requests",
        Some(&operator),
        None,
    )
    .await;
    assert!(
        !overdue_after["requests"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r["id"] == ev_req_id),
        "retired control request must leave overdue-request readiness: {overdue_after}"
    );

    let (_, rems_after) = call(&app, "/api/remediations", Some(&operator), None).await;
    assert!(
        !rems_after["tasks"]
            .as_array()
            .unwrap()
            .iter()
            .any(|t| t["id"] == rem_task_id),
        "retired control review remediation must leave default /api/remediations list: {rems_after}"
    );
    // Source-scoped history lookup on the control review still reads the remediation task.
    let (status, source_rems) = call(
        &app,
        &format!("/api/remediations?sourceKind=control_review&sourceId={review_id}"),
        Some(&operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{source_rems}");
    assert!(
        source_rems["tasks"]
            .as_array()
            .unwrap()
            .iter()
            .any(|t| t["id"] == rem_task_id),
        "review history must still read its remediation task: {source_rems}"
    );

    let (status, iso_after) = call(&app, "/api/iso-27001/readiness", Some(&operator), None).await;
    assert_eq!(status, StatusCode::OK, "{iso_after}");
    assert_eq!(iso_clause7_counts(&iso_after), (0, 0));

    // Evidence periods stop at retired_at UTC date: zero periods start after retired_utc_day.
    let (status, periods_after) = call(
        &app,
        &format!("{CONTROLS}/{id}/evidence-periods"),
        Some(&operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{periods_after}");
    let periods = periods_after["periods"].as_array().unwrap();
    assert!(
        !periods.is_empty(),
        "pre-retirement history periods must remain readable"
    );
    for period in periods {
        let start = period["start"].as_str().unwrap();
        assert!(
            start <= retired_utc_day.as_str(),
            "period starting {start} should not generate after retired_at UTC date {retired_utc_day}: {periods_after}"
        );
    }
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn retired_control_rejects_all_write_routes_with_409_control_retired() {
    let pool = database().await;
    let app = router(&pool);
    let workspace = access::random_token().unwrap();
    let operator = sign_in(&pool, &app, &workspace, "operator", Role::Operator).await;
    let second_op = sign_in(&pool, &app, &workspace, "second-op", Role::Operator).await;
    let today = utc_day(&pool, 0).await;
    let next_year = utc_day(&pool, 365).await;
    let soc2 = "/api/framework-packs/shipped/aicpa-soc2-security/2017";
    let retired_err = (StatusCode::CONFLICT, json!({"error": "control_retired"}));

    let (status, act) = call(
        &app,
        &format!("{soc2}/activation"),
        Some(&operator),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "act-soc2-lock",
            "active": true
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{act}");

    let (status, created) = call(
        &app,
        CONTROLS,
        Some(&operator),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "ctrl-lock",
            "title": "Locked control",
            "objective": "Verify write lock.",
            "scope": "Production",
            "ownerMemberId": "operator",
            "applicability": "applicable",
            "nextReviewOn": next_year
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let id = created["control"]["id"].as_str().unwrap().to_owned();

    // Seed check, item, open request, submitted request, framework mapping, citation, scope link, policy link, document.
    let check_id = format!("chk-lock-{}", "7".repeat(59));
    sqlx::query(
        "INSERT INTO checks (workspace_id, id, title, description, repository, checked_at, status, rule)
         VALUES ($1, $2, 'Lock check', 'Synthetic', 'fixture/repo', statement_timestamp(), 'passed'::check_status, 'github.change-approval@1')",
    )
    .bind(&workspace)
    .bind(&check_id)
    .execute(&pool)
    .await
    .unwrap();
    let (_, review) = call(
        &app,
        &format!("/api/checks/{check_id}/review"),
        Some(&operator),
        None,
    )
    .await;
    let check_digest = review["evidenceRevisionDigest"]
        .as_str()
        .unwrap()
        .to_owned();

    let (status, item_resp) = call(
        &app,
        &format!("{CONTROLS}/{id}/evidence-items"),
        Some(&operator),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "lock-item-1",
            "name": "Runbook",
            "description": "Operations runbook.",
            "type": "document",
            "cadence": "kept_current",
            "interval": null,
            "providingRole": "Ops",
            "need": "required",
            "requiredWhen": null,
            "rule": null
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{item_resp}");
    let item_id = item_resp["item"]["id"].as_str().unwrap().to_owned();

    let (status, open_req_resp) = call(
        &app,
        &format!("{CONTROLS}/{id}/evidence-requests"),
        Some(&operator),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "lock-evreq-open",
            "expectedRevision": 1,
            "assigneeMemberId": "operator",
            "prompt": "Open request",
            "dueOn": next_year
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{open_req_resp}");
    let open_req_id = open_req_resp["request"]["id"].as_str().unwrap().to_owned();

    let (status, sub_req_resp) = call(
        &app,
        &format!("{CONTROLS}/{id}/evidence-requests"),
        Some(&operator),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "lock-evreq-sub",
            "expectedRevision": 1,
            "assigneeMemberId": "operator",
            "prompt": "Submitted request",
            "dueOn": next_year
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{sub_req_resp}");
    let sub_req_id = sub_req_resp["request"]["id"].as_str().unwrap().to_owned();
    let (status, submitted) = call(
        &app,
        &format!("{CONTROLS}/{id}/evidence-requests/{sub_req_id}/submit"),
        Some(&operator),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "lock-sub-1",
            "submission": {
                "kind": "record",
                "title": "Runbook PDF",
                "documentReference": "runbook.pdf",
                "documentDigest": format!("sha256:{}", "b".repeat(64)),
                "evidenceOn": today
            }
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{submitted}");

    let (status, fw_ref) = call(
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
    assert_eq!(status, StatusCode::CREATED, "{fw_ref}");
    let ref_id = fw_ref["reference"]["id"].as_str().unwrap().to_owned();

    let (status, scope_entry) = call(
        &app,
        "/api/program/scope",
        Some(&operator),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "lock-scope",
            "kind": "system",
            "name": "Core DB",
            "description": "Primary database."
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{scope_entry}");
    let scope_id = scope_entry["entry"]["id"].as_str().unwrap().to_owned();
    let (status, scope_link) = call(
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
    assert_eq!(status, StatusCode::CREATED, "{scope_link}");
    let scope_link_id = scope_link["link"]["id"].as_str().unwrap().to_owned();

    let (status, pol_created) = call(
        &app,
        "/api/program/policies",
        Some(&operator),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "lock-pol",
            "title": "Security Policy",
            "content": "Policy text."
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{pol_created}");
    let pol_id = pol_created["revision"]["policyId"]
        .as_str()
        .unwrap()
        .to_owned();
    let (status, pol_linked) = call(
        &app,
        &format!("/api/program/policies/{pol_id}/controls"),
        Some(&operator),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "lock-pol-link",
            "controlIds": [id]
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{pol_linked}");
    let pol_link_id = pol_linked["links"][0]["id"].as_str().unwrap().to_owned();

    let (status, mapped) = call(
        &app,
        &format!("{soc2}/mappings"),
        Some(&operator),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "lock-fw-map",
            "requirementIdentifier": "CC8.1",
            "controlId": id
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{mapped}");

    let doc_id: i64 = sqlx::query_scalar(
        "INSERT INTO evidence_documents
            (workspace_id, title, classification, owner_member_id, created_by_member_id, request_id)
         VALUES ($1, 'Stored Runbook', 'confidential', 'operator', 'operator', 'lock-doc') RETURNING id",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO evidence_document_versions
            (workspace_id, document_id, version, content_digest, size_bytes, content_type, file_name, uploaded_by_member_id, request_id)
         VALUES ($1, $2, 1, $3, 128, 'application/pdf', 'runbook.pdf', 'operator', 'lock-doc-v1')",
    )
    .bind(&workspace)
    .bind(doc_id)
    .bind("c".repeat(64))
    .execute(&pool)
    .await
    .unwrap();

    // An edit that changes nothing is refused as unchanged while the control is active; once it is
    // retired, the same edit is refused as retired first.
    let (status, history) = call(
        &app,
        &format!("{CONTROLS}/{id}/revisions"),
        Some(&operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{history}");
    let head_revision = history["revisions"][0]["revision"].clone();
    let unchanged_edit = |request_id: &str| {
        json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": request_id,
            "expectedRevision": head_revision,
            "title": "Locked control",
            "objective": "Verify write lock.",
            "scope": "Production",
            "ownerMemberId": "operator",
            "applicability": "applicable",
            "nextReviewOn": next_year
        })
    };
    assert_eq!(
        call(
            &app,
            &format!("{CONTROLS}/{id}/revisions"),
            Some(&operator),
            Some(unchanged_edit("pre-retire-unchanged-edit")),
        )
        .await,
        (StatusCode::CONFLICT, json!({"error": "control_unchanged"}))
    );

    // Now retire the control.
    let (status, retired) = call(
        &app,
        &format!("{CONTROLS}/{id}/retire"),
        Some(&operator),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "retire-lock-ctrl",
            "reason": "Retired for write lock verification."
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{retired}");

    // Every single control-mutating write route must return 409 control_retired.
    assert_eq!(
        call(
            &app,
            &format!("{CONTROLS}/{id}/evidence-links"),
            Some(&operator),
            Some(json!({
                "workspaceId": workspace,
                "memberId": "operator",
                "expectedRevision": 1,
                "checkId": check_id,
                "evidenceRevisionDigest": check_digest
            })),
        )
        .await,
        retired_err
    );
    assert_eq!(
        call(
            &app,
            &format!("{CONTROLS}/{id}/manual-evidence"),
            Some(&operator),
            Some(json!({
                "workspaceId": workspace,
                "memberId": "operator",
                "requestId": "post-retire-man",
                "expectedRevision": 1,
                "title": "Late manual",
                "documentReference": "late.pdf",
                "documentDigest": format!("sha256:{}", "a".repeat(64)),
                "evidenceOn": today
            })),
        )
        .await,
        retired_err
    );
    assert_eq!(
        call(
            &app,
            &format!("{CONTROLS}/{id}/manual-evidence"),
            Some(&operator),
            Some(json!({
                "workspaceId": workspace,
                "memberId": "operator",
                "requestId": "post-retire-man-url",
                "expectedRevision": 1,
                "title": "Late external reference",
                "documentReference": "https://drive.example.com/Shared Drive/late review.pdf",
                "evidenceOn": today
            })),
        )
        .await,
        retired_err
    );
    assert_eq!(
        call(
            &app,
            &format!("{CONTROLS}/{id}/document-pins"),
            Some(&operator),
            Some(json!({
                "workspaceId": workspace,
                "memberId": "operator",
                "requestId": "post-retire-pin",
                "expectedRevision": 1,
                "documentId": doc_id.to_string(),
                "version": 1,
                "evidenceOn": today
            })),
        )
        .await,
        retired_err
    );
    assert_eq!(
        call(
            &app,
            &format!("{CONTROLS}/{id}/evidence-items"),
            Some(&operator),
            Some(json!({
                "workspaceId": workspace,
                "memberId": "operator",
                "requestId": "post-retire-item",
                "name": "Late item",
                "description": "Blocked.",
                "type": "document",
                "cadence": "kept_current",
                "interval": null,
                "providingRole": "Ops",
                "need": "required",
                "requiredWhen": null,
                "rule": null
            })),
        )
        .await,
        retired_err
    );
    assert_eq!(
        call(
            &app,
            &format!("{CONTROLS}/{id}/evidence-items/{item_id}/documents"),
            Some(&operator),
            Some(json!({
                "workspaceId": workspace,
                "memberId": "operator",
                "requestId": "post-retire-item-doc",
                "documentId": doc_id.to_string(),
                "version": 1,
                "evidenceOn": today
            })),
        )
        .await,
        retired_err
    );
    assert_eq!(
        call(
            &app,
            &format!("{CONTROLS}/{id}/evidence-items/{item_id}/checks"),
            Some(&operator),
            Some(json!({
                "workspaceId": workspace,
                "memberId": "operator",
                "requestId": "post-retire-item-chk",
                "checkId": check_id,
                "evidenceRevisionDigest": check_digest
            })),
        )
        .await,
        retired_err
    );
    assert_eq!(
        call(
            &app,
            &format!("{CONTROLS}/{id}/evidence-requests"),
            Some(&operator),
            Some(json!({
                "workspaceId": workspace,
                "memberId": "operator",
                "requestId": "post-retire-evreq",
                "expectedRevision": 1,
                "assigneeMemberId": "operator",
                "prompt": "Blocked request",
                "dueOn": next_year
            })),
        )
        .await,
        retired_err
    );
    assert_eq!(
        call(
            &app,
            &format!("{CONTROLS}/{id}/evidence-requests/{open_req_id}/submit"),
            Some(&operator),
            Some(json!({
                "workspaceId": workspace,
                "memberId": "operator",
                "requestId": "post-retire-submit",
                "submission": {
                    "kind": "record",
                    "title": "Blocked submit",
                    "documentReference": "blocked.pdf",
                    "documentDigest": format!("sha256:{}", "e".repeat(64)),
                    "evidenceOn": today
                }
            })),
        )
        .await,
        retired_err
    );
    assert_eq!(
        call(
            &app,
            &format!("{CONTROLS}/{id}/evidence-requests/{open_req_id}/submit"),
            Some(&operator),
            Some(json!({
                "workspaceId": workspace,
                "memberId": "operator",
                "requestId": "post-retire-submit-url",
                "submission": {
                    "kind": "record",
                    "title": "Blocked external reference",
                    "documentReference": "https://drive.example.com/Shared Drive/blocked.pdf",
                    "evidenceOn": today
                }
            })),
        )
        .await,
        retired_err
    );
    assert_eq!(
        call(
            &app,
            &format!("{CONTROLS}/{id}/evidence-requests/{sub_req_id}/review"),
            Some(&second_op),
            Some(json!({
                "workspaceId": workspace,
                "memberId": "second-op",
                "requestId": "post-retire-evrev",
                "attempt": 1,
                "review": { "kind": "accepted", "reason": "Blocked." }
            })),
        )
        .await,
        retired_err
    );
    assert_eq!(
        call(
            &app,
            &format!("{CONTROLS}/{id}/evidence-requests/{open_req_id}/reassign"),
            Some(&operator),
            Some(json!({
                "workspaceId": workspace,
                "memberId": "operator",
                "requestId": "post-retire-reassign",
                "assigneeMemberId": "second-op",
                "reason": "Blocked."
            })),
        )
        .await,
        retired_err
    );
    assert_eq!(
        call(
            &app,
            &format!("{CONTROLS}/{id}/reviews"),
            Some(&operator),
            Some(json!({
                "workspaceId": workspace,
                "memberId": "operator",
                "requestId": "post-retire-review",
                "expectedRevision": 1,
                "outcome": "confirmed_unchanged",
                "note": "Blocked."
            })),
        )
        .await,
        retired_err
    );
    assert_eq!(
        call(
            &app,
            &format!("{CONTROLS}/{id}/framework-references"),
            Some(&operator),
            Some(json!({
                "workspaceId": workspace,
                "memberId": "operator",
                "expectedRevision": 1,
                "framework": "nist_csf",
                "edition": "2.0",
                "referenceCode": "PR.AA-02"
            })),
        )
        .await,
        retired_err
    );
    assert_eq!(
        delete(
            &app,
            &format!("{CONTROLS}/{id}/framework-references/{ref_id}"),
            Some(&operator),
        )
        .await,
        retired_err
    );
    assert_eq!(
        call(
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
        .await,
        retired_err
    );
    assert_eq!(
        delete(
            &app,
            &format!("{CONTROLS}/{id}/scope-links/{scope_link_id}"),
            Some(&operator),
        )
        .await,
        retired_err
    );
    assert_eq!(
        call(
            &app,
            &format!("/api/program/policies/{pol_id}/controls"),
            Some(&operator),
            Some(json!({
                "workspaceId": workspace,
                "memberId": "operator",
                "requestId": "post-retire-pol-link",
                "controlIds": [id]
            })),
        )
        .await,
        retired_err
    );
    assert_eq!(
        call(
            &app,
            &format!("/api/program/policies/{pol_id}/controls/{pol_link_id}/unlink"),
            Some(&operator),
            Some(json!({
                "workspaceId": workspace,
                "memberId": "operator",
                "requestId": "post-retire-pol-unlink"
            })),
        )
        .await,
        retired_err
    );
    assert_eq!(
        call(
            &app,
            &format!("{soc2}/mappings"),
            Some(&operator),
            Some(json!({
                "workspaceId": workspace,
                "memberId": "operator",
                "requestId": "post-retire-fw-map",
                "requirementIdentifier": "CC6.1",
                "controlId": id
            })),
        )
        .await,
        retired_err
    );
    assert_eq!(
        delete(
            &app,
            &format!("{soc2}/mappings/CC8.1/{id}"),
            Some(&operator),
        )
        .await,
        retired_err
    );
    assert_eq!(
        call(
            &app,
            "/api/controls/reassign-owner",
            Some(&operator),
            Some(json!({
                "workspaceId": workspace,
                "memberId": "operator",
                "requestId": "post-retire-bulk-owner",
                "controlIds": [id],
                "ownerMemberId": "second-op"
            })),
        )
        .await,
        retired_err
    );
    assert_eq!(
        call(
            &app,
            &format!("{CONTROLS}/{id}/revisions"),
            Some(&operator),
            Some(unchanged_edit("post-retire-unchanged-edit")),
        )
        .await,
        retired_err
    );
    assert_eq!(
        call(
            &app,
            "/api/controls/evidence-requests",
            Some(&operator),
            Some(json!({
                "workspaceId": workspace,
                "memberId": "operator",
                "requestId": "post-retire-bulk-evreq",
                "controlIds": [id],
                "assigneeMemberId": "operator",
                "prompt": "Blocked bulk request",
                "dueOn": next_year
            })),
        )
        .await,
        retired_err
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn health_latest_failed_check_at_item_linked_check_ids_and_readiness_parity() {
    let pool = database().await;
    let app = router(&pool);
    let workspace = access::random_token().unwrap();
    let operator = sign_in(&pool, &app, &workspace, "operator", Role::Operator).await;
    let old_day = utc_day(&pool, -130).await;
    let next_year = utc_day(&pool, 365).await;
    let soc2 = "/api/framework-packs/shipped/aicpa-soc2-security/2017";

    let (status, act) = call(
        &app,
        &format!("{soc2}/activation"),
        Some(&operator),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "act-soc2-parity",
            "active": true
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{act}");

    // 1. Check failed timestamp + multi-check linkedCheckIds (595-4 & 595-9).
    let (status, created) = call(
        &app,
        CONTROLS,
        Some(&operator),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "ctrl-check-ts",
            "title": "PR checks",
            "objective": "Verify checks.",
            "scope": "Repos",
            "ownerMemberId": "operator",
            "applicability": "applicable",
            "nextReviewOn": next_year
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let cid = created["control"]["id"].as_str().unwrap().to_owned();

    let (status, item_resp) = call(
        &app,
        &format!("{CONTROLS}/{cid}/evidence-items"),
        Some(&operator),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "auto-item-1",
            "name": "Automated check",
            "description": "Linked checks.",
            "type": "automated",
            "cadence": "continuous",
            "interval": null,
            "providingRole": "Eng",
            "need": "required",
            "requiredWhen": null,
            "rule": null
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{item_resp}");
    let auto_item_id = item_resp["item"]["id"].as_str().unwrap().to_owned();

    let older_fail = format!("chk-old-fail-{}", "1".repeat(55));
    let newer_insuff = format!("chk-new-ins-{}", "2".repeat(56));
    sqlx::query(
        "INSERT INTO checks (workspace_id, id, title, description, repository, checked_at, status, rule)
         VALUES
           ($1, $2, 'Older failed', 'Synthetic', 'fixture/repo', statement_timestamp() - interval '2 days', 'failed'::check_status, 'github.change-approval@1'),
           ($1, $3, 'Newer insufficient', 'Synthetic', 'fixture/repo', statement_timestamp(), 'insufficient_evidence'::check_status, 'github.change-approval@1')",
    )
    .bind(&workspace)
    .bind(&older_fail)
    .bind(&newer_insuff)
    .execute(&pool)
    .await
    .unwrap();

    for (req_id, chk) in [
        ("lnk-1", older_fail.as_str()),
        ("lnk-2", newer_insuff.as_str()),
    ] {
        let (_, rev) = call(
            &app,
            &format!("/api/checks/{chk}/review"),
            Some(&operator),
            None,
        )
        .await;
        let digest = rev["evidenceRevisionDigest"].as_str().unwrap();
        let (status, linked) = call(
            &app,
            &format!("{CONTROLS}/{cid}/evidence-items/{auto_item_id}/checks"),
            Some(&operator),
            Some(json!({
                "workspaceId": workspace,
                "memberId": "operator",
                "requestId": req_id,
                "checkId": chk,
                "evidenceRevisionDigest": digest
            })),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{linked}");
    }

    let current = read_current_from_revisions(&app, &operator, &cid).await;
    assert_eq!(current["health"]["state"], "check_failed");
    assert_eq!(
        current["health"]["latestCheckResult"],
        "insufficient_evidence"
    );
    assert!(current["health"]["latestFailedCheckAt"].is_string());
    assert_ne!(
        current["health"]["latestFailedCheckAt"], current["health"]["latestCheckAt"],
        "latestFailedCheckAt must report the failing check's timestamp, not the newer insufficient check: {current}"
    );

    let (status, items_page) = call(
        &app,
        &format!("{CONTROLS}/{cid}/evidence-items"),
        Some(&operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{items_page}");
    let linked_ids: Vec<&str> = items_page["items"][0]["linkedCheckIds"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|v| v.as_str())
        .collect();
    assert!(linked_ids.contains(&older_fail.as_str()), "{items_page}");
    assert!(linked_ids.contains(&newer_insuff.as_str()), "{items_page}");
    assert_eq!(
        items_page["items"][0]["latestFailedCheckAt"], current["health"]["latestFailedCheckAt"],
        "evidence item latestFailedCheckAt must match the failing check timestamp: {items_page}"
    );
    assert_ne!(
        items_page["items"][0]["latestFailedCheckAt"],
        items_page["items"][0]["latestCheck"]["checkedAt"],
        "evidence item latestFailedCheckAt must not report the newer insufficient check timestamp: {items_page}"
    );

    // 2. Periodic item with interval: null inherits quarterly control interval in framework readiness (595-10a).
    let (status, per_ctrl) = call(
        &app,
        CONTROLS,
        Some(&operator),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "ctrl-periodic-readiness",
            "title": "Quarterly access review",
            "objective": "Review access quarterly.",
            "scope": "Production",
            "ownerMemberId": "operator",
            "applicability": "applicable",
            "nextReviewOn": next_year,
            "evidenceCadence": "periodic_manual",
            "evidenceInterval": "quarterly"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{per_ctrl}");
    let pid = per_ctrl["control"]["id"].as_str().unwrap().to_owned();

    // Give the control current manual evidence today, plus a required periodic item with interval: null
    // whose own linked document is 130 days old (> 1 quarter = stale).
    let today = utc_day(&pool, 0).await;
    record_manual_evidence(&app, &workspace, &operator, &pid, "man-today", &today).await;
    let (status, per_item) = call(
        &app,
        &format!("{CONTROLS}/{pid}/evidence-items"),
        Some(&operator),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "per-item-1",
            "name": "Quarterly review signoff",
            "description": "Quarterly signoff export.",
            "type": "document",
            "cadence": "periodic",
            "interval": null,
            "providingRole": "IT",
            "need": "required",
            "requiredWhen": null,
            "rule": null
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{per_item}");
    let per_item_id = per_item["item"]["id"].as_str().unwrap().to_owned();

    let doc_id: i64 = sqlx::query_scalar(
        "INSERT INTO evidence_documents
            (workspace_id, title, classification, owner_member_id, created_by_member_id, request_id)
         VALUES ($1, 'Old Q review', 'confidential', 'operator', 'operator', 'old-q-doc') RETURNING id",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO evidence_document_versions
            (workspace_id, document_id, version, content_digest, size_bytes, content_type, file_name, uploaded_by_member_id, request_id)
         VALUES ($1, $2, 1, $3, 64, 'application/pdf', 'old.pdf', 'operator', 'old-q-doc-v1')",
    )
    .bind(&workspace)
    .bind(doc_id)
    .bind("d".repeat(64))
    .execute(&pool)
    .await
    .unwrap();
    let (status, doc_linked) = call(
        &app,
        &format!("{CONTROLS}/{pid}/evidence-items/{per_item_id}/documents"),
        Some(&operator),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "link-old-doc",
            "documentId": doc_id.to_string(),
            "version": 1,
            "evidenceOn": old_day
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{doc_linked}");
    assert_eq!(doc_linked["item"]["state"], "stale");

    let (status, mapped) = call(
        &app,
        &format!("{soc2}/mappings"),
        Some(&operator),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "map-periodic-parity",
            "requirementIdentifier": "CC1.1",
            "controlId": pid
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{mapped}");
    let (status, readiness) = call(&app, &format!("{soc2}/readiness"), Some(&operator), None).await;
    assert_eq!(status, StatusCode::OK, "{readiness}");
    assert!(
        readiness["readiness"]["evidenceDocuments"]["missing"]
            .as_array()
            .unwrap()
            .iter()
            .any(|item| item["itemId"] == per_item_id && item["state"] == "stale"),
        "framework readiness must inherit quarterly interval and flag stale periodic item: {readiness}"
    );
    assert!(
        readiness["readiness"]["requirements"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r["identifier"] == "CC1.1" && r["state"] == "not_met"),
        "CC1.1 must be not_met when periodic item inheriting control interval is stale: {readiness}"
    );

    // 3. Unreported custom-rule check counts in evidence item insufficientCheckCount (595-10b).
    let (status, rule_resp) = call(
        &app,
        "/api/custom-rules",
        Some(&operator),
        Some(json!({
            "requestId": "def-stale-rule",
            "id": "backups.nightly-parity",
            "title": "Nightly backup parity",
            "description": "Nightly backup restore check.",
            "passesWhen": "Restore succeeded.",
            "failsWhen": "Restore failed.",
            "cadenceHours": 24
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{rule_resp}");
    let (_, token_page) = call(&app, "/api/api-tokens", Some(&operator), None).await;
    let (status, tok_resp) = call(
        &app,
        "/api/api-tokens",
        Some(&operator),
        Some(json!({
            "requestId": "tok-nr-parity",
            "name": "Nightly backup script",
            "scopes": ["push_results"],
            "customRules": ["backups.nightly-parity"],
            "expiresOn": token_page["expiry"]["defaultExpiresOn"]
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{tok_resp}");
    let api_token_id: i64 = tok_resp["token"]["id"].as_str().unwrap().parse().unwrap();

    let stale_custom_chk = format!("chk-custom-nr-{}", "9".repeat(54));
    sqlx::query(
        "INSERT INTO checks (workspace_id, id, title, description, repository, checked_at, status, rule)
         VALUES ($1, $2, 'Nightly backup', 'Synthetic', 'db-1', statement_timestamp() - interval '72 hours', 'passed'::check_status, 'backups.nightly-parity@1')",
    )
    .bind(&workspace)
    .bind(&stale_custom_chk)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO custom_rule_results
            (workspace_id, check_id, rule_id, api_token_id, idempotency_key, request_digest, subject, reported_outcome, observed_at, received_at, coverage)
         VALUES ($1, $2, 'backups.nightly-parity', $3, 'nr-idem-1', $4, 'db-1', 'passed'::check_status, statement_timestamp() - interval '72 hours', statement_timestamp() - interval '72 hours', 'complete')",
    )
    .bind(&workspace)
    .bind(&stale_custom_chk)
    .bind(api_token_id)
    .bind([0u8; 32].as_slice())
    .execute(&pool)
    .await
    .unwrap();
    let (_, rev) = call(
        &app,
        &format!("/api/checks/{stale_custom_chk}/review"),
        Some(&operator),
        None,
    )
    .await;
    let nr_digest = rev["evidenceRevisionDigest"].as_str().unwrap();
    let (status, nr_ctrl) = call(
        &app,
        CONTROLS,
        Some(&operator),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "ctrl-nr-item",
            "title": "Custom rule control",
            "objective": "Verify nightly backups.",
            "scope": "Databases",
            "ownerMemberId": "operator",
            "applicability": "applicable",
            "nextReviewOn": next_year
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{nr_ctrl}");
    let nr_id = nr_ctrl["control"]["id"].as_str().unwrap().to_owned();
    let (status, nr_item) = call(
        &app,
        &format!("{CONTROLS}/{nr_id}/evidence-items"),
        Some(&operator),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "nr-item-1",
            "name": "Nightly backup test",
            "description": "Custom rule check.",
            "type": "automated",
            "cadence": "continuous",
            "interval": null,
            "providingRole": "Ops",
            "need": "required",
            "requiredWhen": null,
            "rule": null
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{nr_item}");
    let nr_item_id = nr_item["item"]["id"].as_str().unwrap().to_owned();
    let (status, nr_linked) = call(
        &app,
        &format!("{CONTROLS}/{nr_id}/evidence-items/{nr_item_id}/checks"),
        Some(&operator),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "nr-link-1",
            "checkId": stale_custom_chk,
            "evidenceRevisionDigest": nr_digest
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{nr_linked}");
    assert_eq!(
        nr_linked["item"]["insufficientCheckCount"], 1,
        "unreported custom-rule passed check must increment insufficientCheckCount: {nr_linked}"
    );
    let nr_current = read_current_from_revisions(&app, &operator, &nr_id).await;
    assert_eq!(nr_current["health"]["state"], "check_insufficient");
    assert_eq!(nr_current["health"]["notReportedChecks"], 1);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL"]
async fn retiring_control_clears_scope_open_work_blocks_risk_treatment_and_iso_traceability() {
    let pool = database().await;
    let app = router(&pool);
    let workspace = access::random_token().unwrap();
    let operator = sign_in(&pool, &app, &workspace, "operator", Role::Operator).await;
    let today = utc_day(&pool, 0).await;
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
            "dueOn": today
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
