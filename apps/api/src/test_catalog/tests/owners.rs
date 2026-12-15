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
