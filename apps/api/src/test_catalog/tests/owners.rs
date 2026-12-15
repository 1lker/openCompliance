use super::*;

async fn put_owner(app: &Router, rule: &str, cookie: &str, body: Value) -> (StatusCode, Value) {
    let response = app
        .clone()
        .oneshot(
            Request::put(format!("/api/test-catalog/{rule}/owner"))
                .header(header::ORIGIN, ORIGIN)
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::COOKIE, cookie)
                .body(Body::from(body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    let status = response.status();
    let bytes = to_bytes(response.into_body(), 1024 * 1024).await.unwrap();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

fn listed_owner(catalog: &Value, rule: &str) -> Value {
    catalog["entries"]
        .as_array()
        .unwrap()
        .iter()
        .find(|entry| entry["ruleId"] == rule)
        .map(|entry| entry["owner"].clone())
        .unwrap()
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn a_test_is_owned_by_its_main_controls_owner_until_an_operator_chooses_another() {
    let pool = database().await;
    let workspace = access::random_token().unwrap();
    let app = app(&pool, Some(&workspace));
    let operator = sign_in(&pool, &app, &workspace, "operator", Role::Operator).await;
    let lead = sign_in(&pool, &app, &workspace, "lead", Role::Operator).await;
    let reviewer = sign_in(&pool, &app, &workspace, "reviewer", Role::Reviewer).await;
    let other_workspace = access::random_token().unwrap();
    let other = sign_in(&pool, &app, &other_workspace, "operator", Role::Operator).await;

    // No control names the test and no one was chosen: it has no owner.
    let (status, detail) = get(&app, &format!("/api/test-catalog/{GITHUB}"), &operator).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(detail["entry"].get("owner"), None);

    // The oldest control in use that names the test is its main control.
    let rule = format!("{GITHUB}@1");
    let main = create_control(&app, &operator, &workspace, "Change approval", Some(&rule)).await;
    create_control(&app, &operator, &workspace, "Review gate", Some(&rule)).await;
    let (_, detail) = get(&app, &format!("/api/test-catalog/{GITHUB}"), &operator).await;
    let owner = &detail["entry"]["owner"];
    assert_eq!(owner["person"]["id"], "operator");
    assert_eq!(owner["source"], "control");
    assert_eq!(owner["control"]["controlId"], main.as_str());
    assert_eq!(owner["control"]["title"], "Change approval");
    assert_eq!(owner["chosenBy"], Value::Null);

    // An operator chooses another owner; the list and the test's page agree.
    let (status, changed) =
        put_owner(&app, GITHUB, &operator, json!({"ownerMemberId": "lead"})).await;
    assert_eq!(status, StatusCode::OK, "{changed}");
    assert_eq!(changed["ruleId"], GITHUB);
    assert_eq!(changed["owner"]["person"]["id"], "lead");
    assert_eq!(changed["owner"]["source"], "chosen");
    assert_eq!(changed["owner"]["chosenBy"]["id"], "operator");
    assert_eq!(changed["owner"]["control"]["controlId"], main.as_str());
    let (_, catalog) = get(&app, "/api/test-catalog", &operator).await;
    assert_eq!(listed_owner(&catalog, GITHUB)["person"]["id"], "lead");
    assert_eq!(listed_owner(&catalog, GOOGLE), Value::Null);

    // Choosing the same owner again keeps who chose it.
    let (status, again) = put_owner(&app, GITHUB, &lead, json!({"ownerMemberId": "lead"})).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(again["owner"]["chosenBy"]["id"], "operator");

    // A reviewer never reads owners and may not choose one.
    let (status, catalog) = get(&app, "/api/test-catalog", &reviewer).await;
    assert_eq!(status, StatusCode::OK);
    assert!(
        catalog["entries"]
            .as_array()
            .unwrap()
            .iter()
            .all(|entry| entry["owner"].is_null())
    );
    let (status, _) = put_owner(
        &app,
        GITHUB,
        &reviewer,
        json!({"ownerMemberId": "reviewer"}),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // The owner must be a member who may own remediation work in this workspace.
    for refused in ["reviewer", "nobody"] {
        let (status, _) =
            put_owner(&app, GITHUB, &operator, json!({"ownerMemberId": refused})).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{refused}");
    }
    let (status, _) = put_owner(&app, GITHUB, &other, json!({"ownerMemberId": "lead"})).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, _) = put_owner(
        &app,
        "github.no-such-test",
        &operator,
        json!({"ownerMemberId": "lead"}),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    for invalid in [
        json!({}),
        json!({"ownerMemberId": ""}),
        json!({"ownerMemberId": "lead", "x": 1}),
    ] {
        let (status, _) = put_owner(&app, GITHUB, &operator, invalid.clone()).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{invalid}");
    }
    let (_, other_detail) = get(&app, &format!("/api/test-catalog/{GITHUB}"), &other).await;
    assert_eq!(other_detail["entry"].get("owner"), None);

    // Choosing no one returns the test to its main control's owner.
    let (status, cleared) =
        put_owner(&app, GITHUB, &operator, json!({"ownerMemberId": null})).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(cleared["owner"]["person"]["id"], "operator");
    assert_eq!(cleared["owner"]["source"], "control");
    let chosen: i64 =
        sqlx::query_scalar("SELECT count(*) FROM test_owners WHERE workspace_id = $1")
            .bind(&workspace)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(chosen, 0);
}

/// Records a Google Workspace run in which one selected super admin does not have 2-Step
/// Verification enforced.
async fn record_google_failure(pool: &PgPool, workspace: &str, at: &str) -> String {
    let scope = Scope::new("C03northwind".into(), vec!["201".into(), "202".into()]).unwrap();
    let mut lapsed = account("202");
    lapsed.enforced = false;
    let observations = [account("201"), lapsed];
    let result = google::result(&scope, time(at), time(at), &observations, None);
    keep(pool, workspace, &result).await
}

async fn open_tasks(pool: &PgPool, workspace: &str) -> Vec<(String, bool, String, Option<String>)> {
    sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT task.owner_member_id, task.opened_automatically, task.severity::text,
                task.failure_check_id
         FROM remediation_tasks task WHERE task.workspace_id = $1 AND {}
         ORDER BY task.id",
        open_compliance_connectors::checks::TASK_OPEN
    )))
    .bind(workspace)
    .fetch_all(pool)
    .await
    .unwrap()
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn a_failing_test_opens_one_task_for_its_owner_and_a_later_complete_pass_closes_it() {
    let pool = database().await;
    let workspace = access::random_token().unwrap();
    let app = app(&pool, None);
    let operator = sign_in(&pool, &app, &workspace, "operator", Role::Operator).await;

    // A failing test nobody owns opens nothing.
    let failed = record_google_failure(&pool, &workspace, "2026-12-01T10:00:00Z").await;
    assert_eq!(
        crate::test_owners::open_for_workspace(&pool, &workspace)
            .await
            .unwrap(),
        0
    );
    assert!(open_tasks(&pool, &workspace).await.is_empty());

    // Once a control names the test, its owner gets one task, opened by the job.
    let rule = format!("{GOOGLE}@1");
    create_control(
        &app,
        &operator,
        &workspace,
        "Two-step verification",
        Some(&rule),
    )
    .await;
    assert_eq!(
        crate::test_owners::open_for_workspace(&pool, &workspace)
            .await
            .unwrap(),
        1
    );
    let tasks = open_tasks(&pool, &workspace).await;
    assert_eq!(
        tasks,
        [(
            "operator".to_owned(),
            true,
            "medium".to_owned(),
            Some(failed.clone())
        )]
    );

    // Running again, or after the same failure again, opens nothing new.
    record_google_failure(&pool, &workspace, "2026-12-02T10:00:00Z").await;
    assert_eq!(
        crate::test_owners::open_for_workspace(&pool, &workspace)
            .await
            .unwrap(),
        0
    );
    assert_eq!(open_tasks(&pool, &workspace).await.len(), 1);

    // The task reads as opened automatically.
    let (status, list) = get(&app, "/api/remediations", &operator).await;
    assert_eq!(status, StatusCode::OK, "{list}");
    let listed = list["tasks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|task| task["checkId"] == failed.as_str() || task["sourceId"] == failed.as_str())
        .cloned()
        .unwrap_or_else(|| panic!("{list}"));
    assert_eq!(listed["openedAutomatically"], true);

    // A later complete pass closes it, and nothing opens again.
    record_google(&pool, &workspace, "2026-12-03T10:00:00Z", None).await;
    assert!(open_tasks(&pool, &workspace).await.is_empty());
    assert_eq!(
        crate::test_owners::open_for_workspace(&pool, &workspace)
            .await
            .unwrap(),
        0
    );
}
