use super::*;

const RISKS: &str = "/api/program/risks";

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn risk_reassessments_preserve_scoped_history_and_replay_original_revisions() {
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
    let recorder = sign_in(&pool, &app, &workspace, "recorder", Role::Operator).await;
    let editor = sign_in(&pool, &app, &workspace, "editor", Role::Operator).await;
    sign_in(&pool, &app, &workspace, "old-owner", Role::Operator).await;
    let reviewer = sign_in(&pool, &app, &workspace, "reviewer", Role::Reviewer).await;
    let foreign = sign_in(&pool, &app, &foreign_workspace, "recorder", Role::Operator).await;

    let mut entry = json!({"workspaceId":workspace,"memberId":"recorder","requestId":"scope-1",
        "kind":"system","name":"Checkout","description":"Synthetic checkout system"});
    let (status, first_scope) = call(
        &app,
        "/api/program/scope",
        Some(&recorder),
        Some(entry.clone()),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{first_scope}");
    entry["requestId"] = json!("scope-2");
    entry["name"] = json!("Ledger");
    let (status, second_scope) = call(
        &app,
        "/api/program/scope",
        Some(&recorder),
        Some(entry.clone()),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{second_scope}");
    entry["workspaceId"] = json!(foreign_workspace);
    let (status, foreign_scope) =
        call(&app, "/api/program/scope", Some(&foreign), Some(entry)).await;
    assert_eq!(status, StatusCode::CREATED, "{foreign_scope}");

    let creation = json!({
        "workspaceId":workspace,"memberId":"recorder","requestId":"risk",
        "title":"Delayed settlement","riskStatement":"An outage could delay some payouts.","ownerMemberId":"old-owner",
        "scopeEntryIds":[first_scope["entry"]["id"]],"likelihood":"medium","impact":"high"
    });
    let (status, created) = call(&app, RISKS, Some(&recorder), Some(creation.clone())).await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let first = &created["risk"];
    assert_eq!(first["revision"], 1);
    assert_eq!(first["revisedAt"], first["createdAt"]);
    assert_eq!(first["revisedByMemberId"], first["createdByMemberId"]);
    let id = first["id"].as_str().unwrap();
    let path = format!("{RISKS}/{id}/revisions");
    let (_, initial) = call(&app, &path, Some(&recorder), None).await;
    assert_eq!(initial["revisions"], json!([first]));

    let mut update = creation.clone();
    update["expectedRevision"] = json!(1);
    update["requestId"] = json!("reassess-1");
    update["ownerMemberId"] = json!("editor");
    update["scopeEntryIds"] = json!([second_scope["entry"]["id"]]);
    update["impact"] = json!("low");
    update["treatment"] =
        json!({"strategy":"mitigate","rationale":" Add a secondary settlement path. "});
    let hidden = (StatusCode::NOT_FOUND, json!({"error":"not_found"}));
    let wrong_role = (StatusCode::FORBIDDEN, json!({"error":"role_not_allowed"}));
    for (cookie, refused) in [(&reviewer, &wrong_role), (&foreign, &hidden)] {
        assert_eq!(call(&app, &path, Some(cookie), None).await, *refused);
        assert_eq!(
            call(&app, &path, Some(cookie), Some(update.clone())).await,
            *refused
        );
    }
    let mut denial = update.clone();
    denial["workspaceId"] = json!(foreign_workspace);
    assert_eq!(
        call(&app, &path, Some(&foreign), Some(denial)).await,
        hidden
    );
    let mut denial = update.clone();
    denial["scopeEntryIds"] = json!([foreign_scope["entry"]["id"]]);
    assert_eq!(
        call(&app, &path, Some(&recorder), Some(denial)).await,
        hidden
    );
    let mut denial = update.clone();
    denial["ownerMemberId"] = json!("reviewer");
    assert_eq!(
        call(&app, &path, Some(&recorder), Some(denial)).await,
        hidden
    );
    assert_eq!(
        call(&app, &path, Some(&editor), Some(update.clone())).await,
        (
            StatusCode::FORBIDDEN,
            json!({"error":"session_binding_mismatch"})
        )
    );
    let foreign_origin = Request::post(&path)
        .header(header::ORIGIN, "http://127.0.0.1:3111")
        .header(header::COOKIE, &recorder)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(update.to_string()))
        .unwrap();
    assert_eq!(
        app.clone().oneshot(foreign_origin).await.unwrap().status(),
        StatusCode::FORBIDDEN
    );
    let mut extra = update.clone();
    extra["approval"] = json!("accepted");
    assert_eq!(
        call(&app, &path, Some(&recorder), Some(extra)).await,
        (StatusCode::BAD_REQUEST, json!({"error":"invalid_request"}))
    );

    let mut normalized = update.clone();
    normalized["scopeEntryIds"] = json!([second_scope["entry"]["id"], second_scope["entry"]["id"]]);
    normalized["treatment"]["rationale"] = json!("Add a secondary settlement path.");
    let (left, right) = tokio::join!(
        call(&app, &path, Some(&recorder), Some(update.clone())),
        call(&app, &path, Some(&recorder), Some(normalized.clone())),
    );
    assert!(
        matches!(
            (left.0, right.0),
            (StatusCode::CREATED, StatusCode::OK) | (StatusCode::OK, StatusCode::CREATED)
        ),
        "{left:?} {right:?}"
    );
    assert_eq!(left.1, right.1);
    let second = &left.1["risk"];
    assert_eq!(second["revision"], 2);
    assert_eq!(second["ownerMemberId"], "editor");
    assert_eq!(second["impact"], "low");
    assert_eq!(
        second["scopeEntries"],
        json!([{"id":second_scope["entry"]["id"],"kind":"system","name":"Ledger"}])
    );
    assert_eq!(second["treatment"], normalized["treatment"]);
    assert_eq!(second["createdAt"], first["createdAt"]);
    assert_eq!(second["revisedByMemberId"], "recorder");

    let next = json!({"workspaceId":workspace,"memberId":"editor","requestId":"reassess-2",
        "expectedRevision":2,"title":"Payout delays","riskStatement":"Some payout timing remains uncertain.",
        "ownerMemberId":"recorder"});
    let mut competitor = next.clone();
    competitor["requestId"] = json!("competing-reassessment");
    let (left_next, right_next) = tokio::join!(
        call(&app, &path, Some(&editor), Some(next)),
        call(&app, &path, Some(&editor), Some(competitor)),
    );
    let third = match (left_next.0, right_next.0) {
        (StatusCode::CREATED, StatusCode::CONFLICT) => {
            assert_eq!(right_next.1, json!({"error":"revision_changed"}));
            left_next.1["risk"].clone()
        }
        (StatusCode::CONFLICT, StatusCode::CREATED) => {
            assert_eq!(left_next.1, json!({"error":"revision_changed"}));
            right_next.1["risk"].clone()
        }
        _ => panic!("expected one winner and one stale reassessment: {left_next:?} {right_next:?}"),
    };
    assert_eq!(third["revision"], 3);
    assert_eq!(third["createdByMemberId"], "recorder");
    assert_eq!(third["revisedByMemberId"], "editor");
    assert_eq!(third["scopeEntries"], json!([]));
    for field in ["likelihood", "impact", "treatment"] {
        assert!(third[field].is_null());
    }
    let (_, list) = call(&app, RISKS, Some(&recorder), None).await;
    assert_eq!(list["risks"], json!([third]));
    assert_eq!(
        call(&app, RISKS, Some(&recorder), Some(creation)).await,
        (StatusCode::OK, created.clone())
    );
    assert_eq!(
        call(&app, &path, Some(&recorder), Some(update.clone())).await,
        (StatusCode::OK, left.1.clone())
    );
    normalized["expectedRevision"] = json!(2);
    assert_eq!(
        call(&app, &path, Some(&recorder), Some(normalized)).await,
        (StatusCode::CONFLICT, json!({"error":"request_id_reused"}))
    );

    crate::members::codes::revoke(&pool, &workspace, "editor")
        .await
        .unwrap();
    let mut inactive = second.clone();
    inactive["ownerActive"] = json!(false);
    crate::people::mark_left(&mut inactive, "editor");
    let (_, history) = call(&app, &path, Some(&recorder), None).await;
    let mut expected = json!([third, inactive, first]);
    crate::people::mark_left(&mut expected, "editor");
    assert_eq!(history["revisions"], expected);
    let (status, replay) = call(&app, &path, Some(&recorder), Some(update.clone())).await;
    assert_eq!(status, StatusCode::OK, "{replay}");
    assert_eq!(replay["risk"], inactive);
    update["requestId"] = json!("inactive-owner");
    update["expectedRevision"] = json!(3);
    assert_eq!(
        call(&app, &path, Some(&recorder), Some(update)).await,
        hidden
    );

    sqlx::query(
        "INSERT INTO program_risk_revisions (workspace_id,risk_id,revision,title,risk_statement,owner_member_id,
             active_owner_member_id,revised_by_member_id,request_id)
         SELECT $1,$2,n,'Synthetic revision','Risk description','recorder','recorder','recorder','fixture-' || n
         FROM generate_series(4,33) n",
    )
    .bind(&workspace)
    .bind(id.parse::<i64>().unwrap())
    .execute(&pool)
    .await
    .unwrap();
    let (_, page) = call(&app, &path, Some(&recorder), None).await;
    assert_eq!(page["revisions"].as_array().unwrap().len(), 30);
    assert_eq!(page["revisions"][0]["revision"], 33);
    assert_eq!(page["nextBefore"], "4");
    let (_, older) = call(&app, &format!("{path}?before=4"), Some(&recorder), None).await;
    assert_eq!(older["revisions"], expected);
    assert!(older["nextBefore"].is_null());
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn risk_reassessment_waits_for_owner_revocation_without_locking_the_risk() {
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
    let recorder = sign_in(&pool, &app, &workspace, "recorder", Role::Operator).await;
    sign_in(&pool, &app, &workspace, "owner", Role::Operator).await;
    let original = json!({"workspaceId":workspace,"memberId":"recorder","requestId":"original",
        "title":"Payment delays","riskStatement":"Payouts may be late.","ownerMemberId":"owner"});
    let (status, created) = call(&app, RISKS, Some(&recorder), Some(original.clone())).await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let id = created["risk"]["id"]
        .as_str()
        .unwrap()
        .parse::<i64>()
        .unwrap();
    let path = format!("{RISKS}/{id}/revisions");
    let mut reassessment = original;
    reassessment["requestId"] = json!("replay");
    reassessment["expectedRevision"] = json!(1);

    let mut revoking = pool.begin().await.unwrap();
    let revoking_pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *revoking)
        .await
        .unwrap();
    sqlx::query(
        "SELECT 1 FROM workspace_members WHERE workspace_id=$1 AND member_id='owner' FOR UPDATE",
    )
    .bind(&workspace)
    .fetch_one(&mut *revoking)
    .await
    .unwrap();
    let concurrent_attempt = tokio::spawn({
        let (app, path, recorder, reassessment) = (
            app.clone(),
            path.clone(),
            recorder.clone(),
            reassessment.clone(),
        );
        async move { call(&app, &path, Some(&recorder), Some(reassessment)).await }
    });
    tokio::time::timeout(std::time::Duration::from_secs(5), async {
        loop {
            let blocked: bool = sqlx::query_scalar(
                "SELECT EXISTS (SELECT 1 FROM pg_stat_activity WHERE wait_event_type='Lock'
                  AND query LIKE '%workspace_members%' AND $1=ANY(pg_blocking_pids(pid)))",
            )
            .bind(revoking_pid)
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
    .expect("the reassessment should wait on the owner row");

    sqlx::query("SELECT 1 FROM program_risks WHERE workspace_id=$1 AND id=$2 FOR UPDATE NOWAIT")
        .bind(&workspace)
        .bind(id)
        .fetch_one(&mut *revoking)
        .await
        .expect("revocation must acquire the risk row while the reassessment waits on membership");
    // Make an exact archived request visible at the same time the owner membership disappears.
    sqlx::query(
        "INSERT INTO program_risk_revisions (workspace_id,risk_id,revision,title,risk_statement,
             owner_member_id,active_owner_member_id,revised_by_member_id,request_id)
         VALUES ($1,$2,2,'Payment delays','Payouts may be late.','owner','owner','recorder','replay')",
    )
    .bind(&workspace).bind(id).execute(&mut *revoking).await.unwrap();
    sqlx::query("DELETE FROM workspace_members WHERE workspace_id=$1 AND member_id='owner'")
        .bind(&workspace)
        .execute(&mut *revoking)
        .await
        .unwrap();
    revoking.commit().await.unwrap();

    let (status, saved) =
        tokio::time::timeout(std::time::Duration::from_secs(5), concurrent_attempt)
            .await
            .unwrap()
            .unwrap();
    assert_eq!(status, StatusCode::OK, "{saved}");
    assert_eq!(saved["risk"]["revision"], 2);
    assert_eq!(saved["risk"]["ownerMemberId"], "owner");
    assert_eq!(saved["risk"]["ownerActive"], false);
    assert_eq!(
        call(&app, &path, Some(&recorder), Some(reassessment)).await,
        (StatusCode::OK, saved)
    );
}
