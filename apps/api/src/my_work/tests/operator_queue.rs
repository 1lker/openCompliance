use super::*;

/// Every row of a group as (kind, id, count), in the order the response lists them.
fn rows(body: &Value, group: &str) -> Vec<(String, String, i64)> {
    body["groups"][group]["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|item| {
            (
                item["kind"].as_str().unwrap().to_owned(),
                item["id"].as_str().unwrap().to_owned(),
                item["count"].as_i64().unwrap(),
            )
        })
        .collect()
}

fn row(kind: &str, id: impl ToString, count: i64) -> (String, String, i64) {
    (kind.to_owned(), id.to_string(), count)
}

async fn check(pool: &PgPool, workspace: &str, id: &str, status: &str, checked_at: &str) {
    sqlx::query(
        "INSERT INTO checks (workspace_id,id,title,description,repository,checked_at,status,rule)
         VALUES ($1,$2,$2,'Synthetic check','northwind/payments-api',$3::timestamptz,$4::check_status,'rule')",
    )
    .bind(workspace)
    .bind(id)
    .bind(checked_at)
    .bind(status)
    .execute(pool)
    .await
    .unwrap();
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn a_failing_check_is_every_operators_work_until_someone_follows_it() {
    let pool = pool().await;
    let app = app(&pool, None);
    let workspace = access::random_token().unwrap();
    let priya = sign_in(&pool, &app, &workspace, "priya-shah", Role::Operator).await;
    let marcus = sign_in(&pool, &app, &workspace, "marcus-lee", Role::Operator).await;
    let ines = sign_in(&pool, &app, &workspace, "ines-ortega", Role::Reviewer).await;

    check(
        &pool,
        &workspace,
        "Branch protection on main",
        "failed",
        "2026-11-28T09:00:00Z",
    )
    .await;
    check(
        &pool,
        &workspace,
        "Signed commits required",
        "insufficient_evidence",
        "2026-11-30T09:00:00Z",
    )
    .await;
    check(
        &pool,
        &workspace,
        "Secret scanning enabled",
        "passed",
        "2026-11-29T09:00:00Z",
    )
    .await;

    for operator in [&priya, &marcus] {
        let (status, body) = call(&app, MY_WORK, Some(operator), None).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(
            rows(&body, "waiting"),
            [
                row("failed_check", "Branch protection on main", 1),
                row("insufficient_evidence", "Signed commits required", 1),
            ]
        );
        let failed = &body["groups"]["waiting"]["items"][0];
        assert_eq!(failed["primaryAction"], "open_check");
        assert_eq!(failed["checkId"], "Branch protection on main");
        assert_eq!(failed["waitingSince"], "2026-11-28");
        assert_eq!(failed["dueOn"], Value::Null);
    }
    let (_, body) = call(&app, MY_WORK, Some(&ines), None).await;
    assert_eq!(rows(&body, "waiting"), []);

    // Once a remediation task follows a failure, it is that owner's work, not everyone's.
    seed::remediation(
        &pool,
        &workspace,
        "Dependency review required",
        7,
        "marcus-lee",
    )
    .await;
    let (_, body) = call(&app, MY_WORK, Some(&priya), None).await;
    assert_eq!(
        rows(&body, "waiting"),
        [
            row("failed_check", "Branch protection on main", 1),
            row("insufficient_evidence", "Signed commits required", 1),
        ]
    );
    let (_, body) = call(&app, MY_WORK, Some(&marcus), None).await;
    assert_eq!(
        body["groups"]["noDate"]["items"][0]["kind"],
        "remediation_task"
    );
    assert_eq!(
        body["groups"]["noDate"]["items"][0]["title"],
        "Dependency review required"
    );

    // An exception waiting for its decision follows a failure as well. One that was never decided
    // and is past its expiry follows nothing, so its failure is everyone's work again.
    seed::exception(
        &pool,
        &workspace,
        "Backup encryption",
        8,
        "marcus-lee",
        "1 day",
        "5 days",
    )
    .await;
    seed::exception(
        &pool,
        &workspace,
        "Log retention",
        9,
        "marcus-lee",
        "9 days",
        "-1 day",
    )
    .await;
    let (_, body) = call(&app, MY_WORK, Some(&priya), None).await;
    assert_eq!(
        rows(&body, "waiting"),
        [
            row("failed_check", "Log retention", 1),
            row("failed_check", "Branch protection on main", 1),
            row("insufficient_evidence", "Signed commits required", 1),
        ]
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn reviews_in_one_group_are_one_row_with_their_count_and_the_register_filters_to_them() {
    let pool = pool().await;
    let app = app(&pool, Some(7));
    let workspace = access::random_token().unwrap();
    let priya = sign_in(&pool, &app, &workspace, "priya-shah", Role::Operator).await;
    let marcus = sign_in(&pool, &app, &workspace, "marcus-lee", Role::Operator).await;
    let today = today(&pool).await;

    let mut overdue = Vec::new();
    for (title, days) in [
        ("Access review", 9),
        ("Backup restore test", 2),
        ("Vendor review", 5),
    ] {
        overdue
            .push(seed::control(&pool, &workspace, "priya-shah", title, behind(today, days)).await);
    }
    let due_soon = seed::control(
        &pool,
        &workspace,
        "priya-shah",
        "Incident drill",
        ahead(today, 3),
    )
    .await;
    let mut upcoming = Vec::new();
    for (title, days) in [("Asset inventory", 60), ("Malware protection", 90)] {
        upcoming
            .push(seed::control(&pool, &workspace, "priya-shah", title, ahead(today, days)).await);
    }
    let colleagues = seed::control(
        &pool,
        &workspace,
        "marcus-lee",
        "Change approval",
        behind(today, 4),
    )
    .await;

    let (status, body) = call(&app, MY_WORK, Some(&priya), None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        rows(&body, "overdue"),
        [row("control_review", overdue[0], 3)]
    );
    assert_eq!(body["groups"]["overdue"]["total"], 1);
    assert_eq!(
        body["groups"]["overdue"]["items"][0]["dueOn"],
        json!(behind(today, 9))
    );
    assert_eq!(rows(&body, "dueSoon"), [row("control_review", due_soon, 1)]);
    assert_eq!(
        rows(&body, "upcoming"),
        [row("control_review", upcoming[0], 2)]
    );
    let (_, page) = call(&app, &format!("{MY_WORK}/overdue"), Some(&priya), None).await;
    assert_eq!(page["group"], body["groups"]["overdue"]);
    let (_, body) = call(&app, MY_WORK, Some(&marcus), None).await;
    assert_eq!(
        rows(&body, "overdue"),
        [row("control_review", colleagues, 1)]
    );

    // The grouped row opens the register filtered to exactly the controls it counts.
    for (state, expected) in [
        ("overdue", sorted(&overdue)),
        ("due_soon", sorted(&[due_soon])),
        ("upcoming", sorted(&upcoming)),
    ] {
        let path = format!("/api/controls?owner=priya-shah&review={state}");
        let (status, body) = call(&app, &path, Some(&priya), None).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(control_ids(&body), expected, "{state}");
    }
    let (_, body) = call(&app, "/api/controls?review=overdue", Some(&priya), None).await;
    assert_eq!(
        control_ids(&body),
        sorted(&[overdue.as_slice(), &[colleagues]].concat())
    );
    for bad in [
        "/api/controls?review=late",
        "/api/controls?owner=Priya%20Shah",
    ] {
        assert_eq!(
            call(&app, bad, Some(&priya), None).await.0,
            StatusCode::BAD_REQUEST,
            "{bad}"
        );
    }

    // Reminders still list each review on its own.
    let member = access::Member {
        workspace_id: workspace.clone(),
        member_id: "priya-shah".to_owned(),
        role: Role::Operator,
    };
    let mut connection = pool.acquire().await.unwrap();
    let due = due_work(&mut connection, &member, Some(7)).await.unwrap();
    assert_eq!(due.items.len(), 4);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn operators_are_asked_for_approvals_owners_and_connections_that_need_attention() {
    let pool = pool().await;
    let app = app(&pool, None);
    let workspace = access::random_token().unwrap();
    let priya = sign_in(&pool, &app, &workspace, "priya-shah", Role::Operator).await;
    let sofia = sign_in(&pool, &app, &workspace, "sofia-rossi", Role::Participant).await;
    let today = today(&pool).await;

    let policy: i64 = sqlx::query_scalar(
        "INSERT INTO program_policies (workspace_id,created_by_member_id,request_id,owner_member_id)
         VALUES ($1,'priya-shah','policy','priya-shah') RETURNING id",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO program_policy_revisions (workspace_id,policy_id,revision,title,content,created_by_member_id)
         VALUES ($1,$2,1,'Acceptable use policy','Synthetic policy text','priya-shah')",
    )
    .bind(&workspace)
    .bind(policy)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO program_policy_submissions (workspace_id,policy_id,revision,submitted_at,submitted_by_member_id,request_id)
         VALUES ($1,$2,1,'2026-12-01T10:00:00Z','priya-shah','submit')",
    )
    .bind(&workspace)
    .bind(policy)
    .execute(&pool)
    .await
    .unwrap();
    let unowned = seed::control(
        &pool,
        &workspace,
        "sofia-rossi",
        "Clean desk",
        ahead(today, 30),
    )
    .await;
    for (state, recorded_at) in [
        ("verified", "2026-11-20T08:00:00Z"),
        ("degraded", "2026-12-02T08:00:00Z"),
    ] {
        sqlx::query(
            "INSERT INTO connector_health_events (workspace_id,provider,state,recorded_at)
             VALUES ($1,'github',$2,$3::timestamptz)",
        )
        .bind(&workspace)
        .bind(state)
        .bind(recorded_at)
        .execute(&pool)
        .await
        .unwrap();
    }
    sqlx::query(
        "INSERT INTO connector_health_events (workspace_id,provider,state) VALUES ($1,'slack','verified')",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();

    let (status, body) = call(&app, MY_WORK, Some(&priya), None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        rows(&body, "waiting"),
        [
            row("policy_approval", policy, 1),
            row("connector_attention", "github", 1)
        ]
    );
    let waiting = &body["groups"]["waiting"]["items"];
    assert_eq!(waiting[0]["primaryAction"], "review_policy");
    assert_eq!(waiting[0]["revision"], 1);
    assert_eq!(waiting[0]["waitingSince"], "2026-12-01");
    assert_eq!(waiting[1]["primaryAction"], "open_connection");
    assert_eq!(waiting[1]["title"], "GitHub");
    assert_eq!(waiting[1]["waitingSince"], "2026-12-02");
    assert_eq!(rows(&body, "noDate"), [row("control_owner", unowned, 1)]);
    assert_eq!(
        body["groups"]["noDate"]["items"][0]["primaryAction"],
        "assign_owner"
    );

    let (_, body) = call(&app, MY_WORK, Some(&sofia), None).await;
    assert_eq!(rows(&body, "waiting"), []);
    assert_eq!(rows(&body, "noDate"), []);

    // A reviewed revision, a healthy connection and an operator owner leave the queue.
    sqlx::query(
        "INSERT INTO program_policy_reviews (workspace_id,policy_id,revision,decision,reason,reviewed_by_member_id,request_id)
         VALUES ($1,$2,1,'approved','Reviewed','priya-shah','review')",
    )
    .bind(&workspace)
    .bind(policy)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query("INSERT INTO connector_health_events (workspace_id,provider,state) VALUES ($1,'github','verified')")
        .bind(&workspace)
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query(
        "UPDATE program_controls SET owner_member_id='priya-shah' WHERE workspace_id=$1 AND id=$2",
    )
    .bind(&workspace)
    .bind(unowned)
    .execute(&pool)
    .await
    .unwrap();
    let (_, body) = call(&app, MY_WORK, Some(&priya), None).await;
    assert_eq!(rows(&body, "waiting"), []);
    assert!(
        !rows(&body, "noDate")
            .iter()
            .any(|(kind, _, _)| kind == "control_owner")
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn an_okta_connection_that_needs_attention_is_named_okta() {
    let pool = pool().await;
    let app = app(&pool, None);
    let workspace = access::random_token().unwrap();
    let priya = sign_in(&pool, &app, &workspace, "priya-shah", Role::Operator).await;
    sqlx::query(
        "INSERT INTO connector_health_events (workspace_id,provider,state,recorded_at)
         VALUES ($1,'okta','revoked','2026-12-02T08:00:00Z'::timestamptz)",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();

    let (status, body) = call(&app, MY_WORK, Some(&priya), None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        rows(&body, "waiting"),
        [row("connector_attention", "okta", 1)]
    );
    let item = &body["groups"]["waiting"]["items"][0];
    assert_eq!(item["primaryAction"], "open_connection");
    assert_eq!(item["title"], "Okta");
}
