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
    sqlx::migrate!().run(&pool).await.unwrap();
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
    for cookie in [&reviewer, &foreign] {
        assert_eq!(call(&app, &path, Some(cookie), None).await, hidden);
        assert_eq!(
            call(&app, &path, Some(cookie), Some(update.clone())).await,
            hidden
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

    access::revoke(&pool, &workspace, "editor").await.unwrap();
    let mut inactive = second.clone();
    inactive["ownerActive"] = json!(false);
    let (_, history) = call(&app, &path, Some(&recorder), None).await;
    assert_eq!(history["revisions"], json!([third, inactive, first]));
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
    assert_eq!(older["revisions"], json!([third, inactive, first]));
    assert!(older["nextBefore"].is_null());
}
