use super::*;

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn compensating_control_preserves_exact_revision_and_locks_control_before_check() {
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
    let operator = login(&app, &pool, &workspace, "operator", Role::Operator, None).await;
    let foreign = login(
        &app,
        &pool,
        &foreign_workspace,
        "operator",
        Role::Operator,
        None,
    )
    .await;
    let check = failed_check(&pool, &workspace, 29, false).await;
    let digest = digest(&app, &operator, &check).await;
    let reviewer = login(
        &app,
        &pool,
        &workspace,
        "reviewer",
        Role::Reviewer,
        Some(&check),
    )
    .await;
    let ungranted = login(&app, &pool, &workspace, "ungranted", Role::Reviewer, None).await;
    let approver = login(&app, &pool, &workspace, "approver", Role::Operator, None).await;
    let route = format!("/api/checks/{check}/exceptions");
    let before = format!("{route}?evidenceRevisionDigest={digest}");
    let mut control = json!({"workspaceId":workspace,"memberId":"operator","requestId":"compensating-control",
        "title":"Initial release verification","objective":"Check releases.","scope":"Production",
        "ownerMemberId":"operator","applicability":"applicable","nextReviewOn":"2028-01-01"});
    let (status, initial) = call(&app, "/api/controls", &operator, Some(control.clone())).await;
    assert_eq!(status, StatusCode::CREATED, "{initial}");
    let control_id = initial["control"]["id"].as_str().unwrap();
    let control_number = control_id.parse::<i64>().unwrap();
    let revisions = format!("/api/controls/{control_id}/revisions");
    let mut beta = control.clone();
    beta["workspaceId"] = json!(foreign_workspace);
    let (status, beta_control) = call(&app, "/api/controls", &foreign, Some(beta)).await;
    assert_eq!(status, StatusCode::CREATED, "{beta_control}");
    control["requestId"] = json!("historical-control-revision");
    control["expectedRevision"] = json!(1);
    control["title"] = json!("Historical release verification");
    let (status, history) = call(&app, &revisions, &operator, Some(control.clone())).await;
    assert_eq!(status, StatusCode::CREATED, "{history}");
    control["requestId"] = json!("current-control-revision");
    control["expectedRevision"] = json!(2);
    control["title"] = json!("Current release verification");
    let (status, current) = call(&app, &revisions, &operator, Some(control.clone())).await;
    assert_eq!(status, StatusCode::CREATED, "{current}");
    let proposal = json!({"workspaceId":workspace,"memberId":"operator","requestId":"exception-with-control",
        "evidenceRevisionDigest":digest,"ownerMemberId":"operator",
        "reasonCode":"RESIDUAL_RISK_WITHIN_APPETITE","reason":"Document response coverage.",
        "expiresAt":(Utc::now()+Duration::days(1)).to_rfc3339(),
        "compensatingControl":{"controlId":control_id,"controlRevision":2}});
    let hidden = (StatusCode::NOT_FOUND, json!({"error":"not_found"}));
    let mut denied = proposal.clone();
    denied["compensatingControl"]["controlId"] = beta_control["control"]["id"].clone();
    assert_eq!(call(&app, &route, &operator, Some(denied)).await, hidden);
    let mut missing = proposal.clone();
    missing["compensatingControl"]["controlRevision"] = json!(23);
    assert_eq!(
        call(&app, &route, &operator, Some(missing.clone())).await,
        hidden
    );

    let mut editor = pool.begin().await.unwrap();
    let editor_pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *editor)
        .await
        .unwrap();
    sqlx::query("SELECT 1 FROM program_controls WHERE workspace_id=$1 AND id=$2 FOR UPDATE")
        .bind(&workspace)
        .bind(control_number)
        .fetch_one(&mut *editor)
        .await
        .unwrap();
    let waiting = tokio::spawn({
        let (app, route, operator, proposal) = (
            app.clone(),
            route.clone(),
            operator.clone(),
            proposal.clone(),
        );
        async move { call(&app, &route, &operator, Some(proposal)).await }
    });
    tokio::time::timeout(std::time::Duration::from_secs(5), async {
        loop {
            let blocked: bool = sqlx::query_scalar(
                "SELECT EXISTS (SELECT 1 FROM pg_stat_activity WHERE wait_event_type='Lock'
                  AND query LIKE '%program_controls%' AND $1=ANY(pg_blocking_pids(pid)))",
            )
            .bind(editor_pid)
            .fetch_one(&pool)
            .await
            .unwrap();
            if blocked {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("proposal must wait for the selected control row");
    sqlx::query("SELECT 1 FROM checks WHERE workspace_id=$1 AND id=$2 FOR UPDATE NOWAIT")
        .bind(&workspace)
        .bind(&check)
        .fetch_one(&mut *editor)
        .await
        .expect("control editor can still lock the check while the proposal is waiting");
    editor.commit().await.unwrap();
    let (status, saved) = tokio::time::timeout(std::time::Duration::from_secs(5), waiting)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(status, StatusCode::CREATED, "{saved}");
    let selected = json!({"controlId":control_id,"controlRevision":2,"controlTitle":"Historical release verification"});
    assert_eq!(saved["exception"]["compensatingControl"], selected);
    assert_eq!(
        call(&app, &route, &operator, Some(proposal.clone())).await,
        (StatusCode::OK, saved.clone())
    );
    assert_eq!(
        call(&app, &route, &operator, Some(missing)).await,
        (StatusCode::CONFLICT, json!({"error":"request_id_reused"}))
    );
    let mut removed = proposal.clone();
    removed["compensatingControl"] = Value::Null;
    assert_eq!(
        call(&app, &route, &operator, Some(removed)).await,
        (StatusCode::CONFLICT, json!({"error":"request_id_reused"}))
    );
    let wrong_role = (StatusCode::FORBIDDEN, json!({"error":"role_not_allowed"}));
    assert_eq!(
        call(&app, "/api/controls", &reviewer, None).await,
        wrong_role
    );
    assert_eq!(call(&app, &before, &ungranted, None).await, hidden);
    let (_, review) = call(&app, &before, &reviewer, None).await;
    assert_eq!(review["exception"]["compensatingControl"], selected);
    let id = saved["exception"]["id"].as_str().unwrap();
    let decision = format!("{route}/{id}/decision");
    let approval = json!({"workspaceId":workspace,"memberId":"approver","requestId":"approve-with-control",
        "evidenceRevisionDigest":digest,"decision":"approved","reason":"Temporary response accepted."});
    let (status, approved) = call(&app, &decision, &approver, Some(approval)).await;
    assert_eq!(status, StatusCode::OK, "{approved}");
    assert_eq!(approved["exception"]["compensatingControl"], selected);
    control["requestId"] = json!("later-control-revision");
    control["expectedRevision"] = json!(3);
    control["title"] = json!("Later release verification");
    let (status, later) = call(&app, &revisions, &operator, Some(control)).await;
    assert_eq!(status, StatusCode::CREATED, "{later}");
    let (_, mut retained) = call(&app, &before, &reviewer, None).await;
    // A read also carries the latest expiry a new proposal may have and the maximum length it
    // comes from; a write does not.
    let read_only = retained.as_object_mut().unwrap();
    assert!(read_only.remove("latestExpiresAt").is_some());
    assert!(read_only.remove("maximumMonths").is_some());
    // The reviewer reads the approver's decision as it was recorded, without membership status.
    assert_eq!(
        retained["exception"],
        crate::people::without_status(&approved["exception"])
    );
    assert_eq!(super::digest(&app, &operator, &check).await, digest);

    let beta_id = beta_control["control"]["id"]
        .as_str()
        .unwrap()
        .parse::<i64>()
        .unwrap();
    for (control_id, revision) in [(beta_id, 1), (control_number, 42)] {
        let failure=sqlx::query("UPDATE check_exception_proposals SET compensating_control_id=$3,compensating_control_revision=$4 WHERE workspace_id=$1 AND check_id=$2")
            .bind(&workspace).bind(&check).bind(control_id).bind(revision).execute(&pool).await.unwrap_err();
        assert!(
            failure
                .as_database_error()
                .unwrap()
                .is_foreign_key_violation(),
            "{failure}"
        );
    }
}
