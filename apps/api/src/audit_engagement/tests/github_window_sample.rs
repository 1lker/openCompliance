use super::*;

const WINDOWS: &str = "/api/audit-engagements/github-windows";

async fn stored_window(
    pool: &PgPool,
    workspace: &str,
    scope: (i64, i64),
    from: &str,
    until: &str,
    checks: &[String],
    failure: Option<&str>,
) -> String {
    sqlx::query(
        "INSERT INTO github_collection_checkpoints (workspace_id,installation_id,repository_id)
                 VALUES ($1,$2,$3) ON CONFLICT DO NOTHING",
    )
    .bind(workspace)
    .bind(scope.0)
    .bind(scope.1)
    .execute(pool)
    .await
    .unwrap();
    sqlx::query_scalar("INSERT INTO github_collection_runs (workspace_id,installation_id,repository_id,
             window_from,window_until,captured,check_ids,failure)
         VALUES ($1,$2,$3,$4::text::timestamptz,$5::text::timestamptz,$6,$7,to_jsonb($8::text)) RETURNING id::text")
        .bind(workspace).bind(scope.0).bind(scope.1).bind(from).bind(until)
        .bind(checks.len() as i64).bind(checks).bind(failure).fetch_one(pool).await.unwrap()
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn audit_window_sample_keeps_private_verified_population_and_pins_only_selected_receipts() {
    let pool = PgPool::connect(
        &std::env::var("OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL").unwrap(),
    )
    .await
    .unwrap();
    open_compliance_migrations::MIGRATOR
        .run(&pool)
        .await
        .unwrap();
    let workspace = access::random_token().unwrap();
    let beta = access::random_token().unwrap();
    let app = crate::handoff_package::tests::signed_app(
        AppState {
            pool: pool.clone(),
            evidence_store: None,
            access: AccessPolicy::new(ORIGIN, false, false).unwrap(),
            oidc: None,
            github: None,
        },
        Path::new("unused"),
    );
    let operator = sign_in(&app, &pool, &workspace, "operator", Role::Operator, None).await;
    let reviewer = sign_in(&app, &pool, &workspace, "reviewer", Role::Reviewer, None).await;
    let unassigned = sign_in(&app, &pool, &workspace, "unassigned", Role::Reviewer, None).await;
    let foreign = sign_in(&app, &pool, &beta, "operator", Role::Operator, None).await;
    let lower = "2026-01-01T00:00:00Z";
    let upper = "2026-01-03T00:00:00Z";
    let first = capture(&pool, &workspace, 91, Some(lower)).await;
    let second = capture(&pool, &workspace, 92, Some("2026-01-02T22:00:00Z")).await;
    let same_pull = capture(&pool, &workspace, 91, Some("2026-01-02T12:00:00Z")).await;
    let on_end = capture(&pool, &workspace, 93, Some(upper)).await;
    let corrupted = capture(&pool, &workspace, 94, Some("2026-01-02T12:00:00Z")).await;
    let foreign_capture = capture(&pool, &beta, 95, Some("2026-01-02T12:00:00Z")).await;
    sqlx::query("UPDATE github_change_captures SET record=jsonb_set(record,'{snapshot,authorId}','77') WHERE workspace_id=$1 AND check_id=$2")
        .bind(&workspace).bind(&corrupted).execute(&pool).await.unwrap();
    let full = stored_window(
        &pool,
        &workspace,
        (7, 800),
        lower,
        upper,
        &[first.clone(), second.clone()],
        None,
    )
    .await;
    let zero = stored_window(
        &pool,
        &workspace,
        (7, 800),
        "2026-01-02T00:00:00Z",
        upper,
        &[],
        None,
    )
    .await;
    let partial = stored_window(
        &pool,
        &workspace,
        (7, 800),
        lower,
        upper,
        std::slice::from_ref(&first),
        Some("unavailable"),
    )
    .await;
    let foreign_run = stored_window(
        &pool,
        &beta,
        (7, 800),
        lower,
        upper,
        std::slice::from_ref(&foreign_capture),
        None,
    )
    .await;
    let wrong_repo = stored_window(
        &pool,
        &workspace,
        (8, 801),
        lower,
        upper,
        std::slice::from_ref(&first),
        None,
    )
    .await;
    let repeated = stored_window(
        &pool,
        &workspace,
        (9, 800),
        lower,
        upper,
        &[first.clone(), first.clone()],
        None,
    )
    .await;
    let repeated_pr = stored_window(
        &pool,
        &workspace,
        (10, 800),
        lower,
        upper,
        &[first.clone(), same_pull],
        None,
    )
    .await;
    let outside = stored_window(&pool, &workspace, (11, 800), lower, upper, &[on_end], None).await;
    let damaged = stored_window(
        &pool,
        &workspace,
        (12, 800),
        lower,
        upper,
        &[corrupted],
        None,
    )
    .await;
    let foreign_member = stored_window(
        &pool,
        &workspace,
        (13, 800),
        lower,
        upper,
        &[foreign_capture],
        None,
    )
    .await;
    let hidden = (StatusCode::NOT_FOUND, json!({"error":"not_found"}));
    let wrong_role = (StatusCode::FORBIDDEN, json!({"error":"role_not_allowed"}));
    assert_eq!(call(&app, WINDOWS, &reviewer, None).await, wrong_role);
    assert_eq!(
        call(&app, &format!("{WINDOWS}/{full}"), &foreign, None).await,
        hidden
    );
    assert_eq!(
        call(&app, &format!("{WINDOWS}/{full}"), &reviewer, None).await,
        wrong_role
    );
    assert_eq!(
        call(&app, &format!("{WINDOWS}/{foreign_run}"), &operator, None).await,
        hidden
    );
    let (status, list) = call(&app, WINDOWS, &operator, None).await;
    assert_eq!(status, StatusCode::OK, "{list}");
    assert!(
        list["windows"]
            .as_array()
            .unwrap()
            .iter()
            .any(|entry| entry["collectionRunId"] == zero)
    );
    assert!(
        !list["windows"]
            .as_array()
            .unwrap()
            .iter()
            .any(|entry| entry["collectionRunId"] == partial
                || entry["collectionRunId"] == foreign_run)
    );
    assert_eq!(
        call(&app, &format!("{WINDOWS}/{partial}"), &operator, None).await,
        (
            StatusCode::CONFLICT,
            json!({"error":"github_window_incomplete"})
        )
    );
    for invalid in [
        wrong_repo,
        repeated,
        repeated_pr,
        outside,
        damaged,
        foreign_member,
    ] {
        assert_eq!(
            call(&app, &format!("{WINDOWS}/{invalid}"), &operator, None).await,
            (
                StatusCode::CONFLICT,
                json!({"error":"invalid_github_population"})
            ),
            "{invalid}"
        );
    }
    let (status, detail) = call(&app, &format!("{WINDOWS}/{full}"), &operator, None).await;
    assert_eq!(status, StatusCode::OK, "{detail}");
    let window = &detail["window"];
    assert_eq!(window["sourceCoverage"], "complete");
    assert_eq!(window["populationCount"], 2);
    assert_eq!(window["installationId"], "7");
    assert_eq!(window["repositoryId"], "800");
    assert!(window.get("outcome").is_none());
    assert_eq!(detail["candidates"].as_array().unwrap().len(), 2);

    let selected = check_selection(&app, &operator, &first).await;
    let unsampled = check_selection(&app, &operator, &second).await;
    let input = json!({"workspaceId":workspace,"memberId":"operator","requestId":"old-engagement",
        "title":"Existing change audit","reviewerMemberId":"reviewer","periodFrom":"2026-01-01","accessStartsOn":"2026-01-01", "accessEndsOn":"2999-12-31", "periodUntil":"2026-01-03",
        "selections":[selected]});
    let (status, engagement) = call(&app, ENGAGEMENTS, &operator, Some(input.clone())).await;
    assert_eq!(status, StatusCode::CREATED, "{engagement}");
    let engagement = release(&app, &operator, &engagement).await;
    let id = engagement["id"].as_str().unwrap();
    let root = format!("{ENGAGEMENTS}/{id}");
    let attach = format!("{root}/github-window-sample");
    let export = format!("{root}/export");
    let reviewer_binding = json!({"workspaceId":workspace,"memberId":"reviewer"});
    let (status, before) = call(&app, &export, &reviewer, Some(reviewer_binding.clone())).await;
    assert_eq!(status, StatusCode::OK, "{before}");
    assert!(before.get("githubWindowSample").is_none());
    let sample =
        json!({"checkId":first,"evidenceRevisionDigest":selected["evidenceRevisionDigest"]});
    let payload = json!({"workspaceId":workspace,"memberId":"operator","collectionRunId":full,"samples":[sample]});
    let mut unselected = payload.clone();
    unselected["samples"] =
        json!([{"checkId":second,"evidenceRevisionDigest":unsampled["evidenceRevisionDigest"]}]);
    assert_eq!(
        call(&app, &attach, &operator, Some(unselected)).await,
        (
            StatusCode::CONFLICT,
            json!({"error":"invalid_github_window_sample"})
        )
    );
    let mut no_sample = payload.clone();
    no_sample["samples"] = json!([]);
    assert_eq!(
        call(&app, &attach, &operator, Some(no_sample)).await,
        (
            StatusCode::CONFLICT,
            json!({"error":"invalid_github_window_sample"})
        )
    );
    let mut beta_payload = payload.clone();
    beta_payload["collectionRunId"] = json!(foreign_run);
    assert_eq!(
        call(&app, &attach, &operator, Some(beta_payload)).await,
        hidden
    );
    assert_eq!(
        call(&app, &attach, &reviewer, Some(payload.clone())).await,
        wrong_role
    );
    let (left, right) = tokio::join!(
        call(&app, &attach, &operator, Some(payload.clone())),
        call(&app, &attach, &operator, Some(payload.clone()))
    );
    assert!(
        matches!(
            (left.0, right.0),
            (StatusCode::CREATED, StatusCode::OK) | (StatusCode::OK, StatusCode::CREATED)
        ),
        "{left:?} {right:?}"
    );
    assert_eq!(left.1, right.1);
    let pinned = &left.1["githubWindowSample"];
    assert_eq!(&pinned["window"], window);
    assert_eq!(pinned["samples"], json!([sample]));
    let mut replacement = payload;
    replacement["collectionRunId"] = json!(zero);
    replacement["samples"] = json!([]);
    assert_eq!(
        call(&app, &attach, &operator, Some(replacement)).await,
        (
            StatusCode::CONFLICT,
            json!({"error":"github_window_sample_already_pinned"})
        )
    );
    let (_, reviewer_detail) = call(&app, &root, &reviewer, None).await;
    assert_eq!(&reviewer_detail["githubWindowSample"], pinned);
    assert!(!reviewer_detail.to_string().contains(&second));
    assert_eq!(call(&app, &root, &unassigned, None).await, hidden);
    assert_eq!(
        call(
            &app,
            &format!(
                "{root}/checks/{second}/revisions/{}",
                unsampled["evidenceRevisionDigest"].as_str().unwrap()
            ),
            &reviewer,
            None
        )
        .await,
        hidden
    );
    sqlx::query("UPDATE github_collection_runs SET recorded_at=recorded_at+interval '1 minute' WHERE workspace_id=$1 AND id=$2")
        .bind(&workspace).bind(full.parse::<i64>().unwrap()).execute(&pool).await.unwrap();
    let (status, mut after) = call(&app, &export, &reviewer, Some(reviewer_binding.clone())).await;
    assert_eq!(status, StatusCode::OK, "{after}");
    assert_eq!(after["githubWindowSample"], *pinned);
    assert!(!after.to_string().contains(&second));
    after.as_object_mut().unwrap().remove("githubWindowSample");
    assert_eq!(after, before);
    assert_eq!(
        call(&app, ENGAGEMENTS, &operator, Some(input.clone())).await,
        (StatusCode::OK, engagement)
    );

    let mut zero_input = input;
    zero_input["requestId"] = json!("zero-window");
    zero_input["selections"] = json!([]);
    zero_input["githubWindowSample"] = json!({"collectionRunId":zero,"samples":[]});
    let mut outside = zero_input.clone();
    outside["periodUntil"] = json!("2026-01-02");
    assert_eq!(
        call(&app, ENGAGEMENTS, &operator, Some(outside)).await,
        (
            StatusCode::CONFLICT,
            json!({"error":"github_window_outside_engagement_period"})
        )
    );
    let (status, empty) = call(&app, ENGAGEMENTS, &operator, Some(zero_input.clone())).await;
    assert_eq!(status, StatusCode::CREATED, "{empty}");
    assert_eq!(
        call(&app, ENGAGEMENTS, &operator, Some(zero_input)).await,
        (StatusCode::OK, empty.clone())
    );
    release(&app, &operator, &empty).await;
    let (_, empty_detail) = call(
        &app,
        &format!("{ENGAGEMENTS}/{}", empty["id"].as_str().unwrap()),
        &reviewer,
        None,
    )
    .await;
    assert_eq!(
        empty_detail["githubWindowSample"]["window"]["populationCount"],
        0
    );
    assert_eq!(
        empty_detail["githubWindowSample"]["window"]["sourceCoverage"],
        "complete"
    );
    assert_eq!(empty_detail["githubWindowSample"]["samples"], json!([]));

    let (status, _) = call(
        &app,
        &format!("{root}/revoke"),
        &operator,
        Some(json!({"workspaceId":workspace,"memberId":"operator"})),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(call(&app, &root, &reviewer, None).await, hidden);
    assert_eq!(
        call(&app, &export, &reviewer, Some(reviewer_binding)).await,
        hidden
    );
    let (count,population):(i64,i64)=sqlx::query_as(
        "SELECT (SELECT count(*) FROM access_events WHERE workspace_id=$1 AND kind='audit_github_window_sample_pinned'),
                (SELECT count(*) FROM audit_engagement_github_population WHERE workspace_id=$1)"
    ).bind(&workspace).fetch_one(&pool).await.unwrap();
    assert_eq!((count, population), (2, 2));
}
