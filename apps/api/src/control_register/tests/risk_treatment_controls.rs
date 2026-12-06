use super::*;

const RISKS: &str = "/api/program/risks";

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn treatment_controls_pin_exact_risk_and_control_revisions_privately() {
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
    let operator = sign_in(&pool, &app, &workspace, "operator", Role::Operator).await;
    let peer = sign_in(&pool, &app, &workspace, "peer", Role::Operator).await;
    let reviewer = sign_in(&pool, &app, &workspace, "reviewer", Role::Reviewer).await;
    let tester = sign_in(&pool, &app, &workspace, "tester", Role::Tester).await;
    let foreign = sign_in(&pool, &app, &foreign_workspace, "operator", Role::Operator).await;

    let mut definition = json!({"workspaceId":workspace,"memberId":"operator","requestId":"control",
        "title":"Initial release approval","objective":"Review changes before deployment.",
        "scope":"Production","ownerMemberId":"operator","applicability":"applicable","nextReviewOn":"2027-03-01"});
    let (status, created) = call(&app, CONTROLS, Some(&operator), Some(definition.clone())).await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let control_id = created["control"]["id"].as_str().unwrap();
    let control_revisions = format!("{CONTROLS}/{control_id}/revisions");
    let mut foreign_definition = definition.clone();
    foreign_definition["workspaceId"] = json!(foreign_workspace);
    let (status, foreign_control) =
        call(&app, CONTROLS, Some(&foreign), Some(foreign_definition)).await;
    assert_eq!(status, StatusCode::CREATED, "{foreign_control}");
    definition["requestId"] = json!("second-control");
    definition["expectedRevision"] = json!(1);
    definition["title"] = json!("Second release approval");
    let (status, revised) = call(
        &app,
        &control_revisions,
        Some(&operator),
        Some(definition.clone()),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{revised}");

    let mut risk = json!({"workspaceId":workspace,"memberId":"operator","requestId":"risk",
        "title":"Emergency change delays","riskStatement":"Urgent changes may bypass review.","ownerMemberId":"operator"});
    let (status, created_risk) = call(&app, RISKS, Some(&operator), Some(risk.clone())).await;
    assert_eq!(status, StatusCode::CREATED, "{created_risk}");
    let risk_id = created_risk["risk"]["id"].as_str().unwrap();
    let path = format!("{RISKS}/{risk_id}/treatment-controls");
    let mut pin = json!({"workspaceId":workspace,"memberId":"operator","expectedRiskRevision":1,
        "controlId":control_id,"controlRevision":1});
    let hidden = (StatusCode::NOT_FOUND, json!({"error":"not_found"}));
    let wrong_role = (StatusCode::FORBIDDEN, json!({"error":"role_not_allowed"}));
    for (cookie, refused) in [
        (&reviewer, &wrong_role),
        (&tester, &wrong_role),
        (&foreign, &hidden),
    ] {
        assert_eq!(call(&app, &path, Some(cookie), None).await, *refused);
        assert_eq!(
            call(&app, &path, Some(cookie), Some(pin.clone())).await,
            *refused
        );
    }
    let mut denied = pin.clone();
    denied["workspaceId"] = json!(foreign_workspace);
    denied["controlId"] = foreign_control["control"]["id"].clone();
    assert_eq!(
        call(&app, &path, Some(&foreign), Some(denied.clone())).await,
        hidden
    );
    denied["workspaceId"] = json!(workspace);
    assert_eq!(
        call(&app, &path, Some(&operator), Some(denied)).await,
        hidden
    );
    let mut missing = pin.clone();
    missing["controlRevision"] = json!(200);
    assert_eq!(
        call(&app, &path, Some(&operator), Some(missing)).await,
        hidden
    );
    assert_eq!(
        call(&app, &path, Some(&peer), Some(pin.clone())).await,
        (
            StatusCode::FORBIDDEN,
            json!({"error":"session_binding_mismatch"})
        )
    );

    let (left, right) = tokio::join!(
        call(&app, &path, Some(&operator), Some(pin.clone())),
        call(&app, &path, Some(&operator), Some(pin.clone())),
    );
    assert!(
        matches!(
            (left.0, right.0),
            (StatusCode::CREATED, StatusCode::OK) | (StatusCode::OK, StatusCode::CREATED)
        ),
        "{left:?} {right:?}"
    );
    assert_eq!(left.1, right.1);
    let first = &left.1["link"];
    assert_eq!(first["riskRevision"], 1);
    assert_eq!(first["controlRevision"], 1);
    assert_eq!(first["controlId"], control_id);
    assert_eq!(first["controlTitle"], "Initial release approval");
    assert_eq!(first["linkedByMemberId"], "operator");
    assert!(DateTime::parse_from_rfc3339(first["linkedAt"].as_str().unwrap()).is_ok());
    let (_, risk_list) = call(&app, RISKS, Some(&operator), None).await;
    assert_eq!(risk_list["risks"], json!([created_risk["risk"]]));

    definition["requestId"] = json!("third-control");
    definition["expectedRevision"] = json!(2);
    definition["title"] = json!("Latest release approval");
    let (status, amended) = call(&app, &control_revisions, Some(&operator), Some(definition)).await;
    assert_eq!(status, StatusCode::CREATED, "{amended}");
    let mut second_pin = pin.clone();
    second_pin["controlRevision"] = json!(2);
    let (status, historic) = call(&app, &path, Some(&operator), Some(second_pin)).await;
    assert_eq!(status, StatusCode::CREATED, "{historic}");
    assert_eq!(historic["link"]["controlTitle"], "Second release approval");
    assert_eq!(historic["link"]["controlRevision"], 2);

    risk["requestId"] = json!("reassess");
    risk["expectedRevision"] = json!(1);
    risk["title"] = json!("Changing review exposure");
    let (status, reassessed) = call(
        &app,
        &format!("{RISKS}/{risk_id}/revisions"),
        Some(&operator),
        Some(risk),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{reassessed}");
    let mut replay = pin.clone();
    replay["memberId"] = json!("peer");
    let (status, saved) = call(&app, &path, Some(&peer), Some(replay)).await;
    assert_eq!(status, StatusCode::OK, "{saved}");
    assert_eq!(saved["access"]["memberId"], "peer");
    assert_eq!(&saved["link"], first);
    let mut stale = pin.clone();
    stale["controlRevision"] = json!(3);
    assert_eq!(
        call(&app, &path, Some(&operator), Some(stale)).await,
        (StatusCode::CONFLICT, json!({"error":"revision_changed"}))
    );
    pin["expectedRiskRevision"] = json!(2);
    let (status, newest) = call(&app, &path, Some(&operator), Some(pin)).await;
    assert_eq!(status, StatusCode::CREATED, "{newest}");
    assert_eq!(newest["link"]["riskRevision"], 2);
    assert_ne!(newest["link"]["id"], first["id"]);
    assert_eq!(newest["link"]["controlTitle"], first["controlTitle"]);
    let (_, history) = call(&app, &path, Some(&operator), None).await;
    assert_eq!(
        history["links"],
        json!([newest["link"], historic["link"], first])
    );

    let risk_id = risk_id.parse::<i64>().unwrap();
    let control_id = control_id.parse::<i64>().unwrap();
    let foreign_id = foreign_control["control"]["id"]
        .as_str()
        .unwrap()
        .parse::<i64>()
        .unwrap();
    for (risk_revision, control, control_revision) in
        [(1, foreign_id, 1), (99, control_id, 1), (1, control_id, 99)]
    {
        let error = sqlx::query(
            "INSERT INTO risk_treatment_controls (workspace_id,risk_id,risk_revision,control_id,control_revision,linked_by_member_id)
             VALUES ($1,$2,$3,$4,$5,'operator')",
        )
        .bind(&workspace).bind(risk_id).bind(risk_revision).bind(control).bind(control_revision)
        .execute(&pool).await.unwrap_err();
        assert!(
            error
                .as_database_error()
                .unwrap()
                .is_foreign_key_violation(),
            "{error}"
        );
    }
    sqlx::query(
        "WITH fixtures AS (
             INSERT INTO program_controls (workspace_id,title,objective,scope,owner_member_id,applicability,
                  next_review_on,created_by_member_id,request_id)
             SELECT $1,'Fixture ' || n,'Synthetic objective','Synthetic scope','operator','applicable',
                    '2027-03-01','operator','treatment-fixture-' || n FROM generate_series(1,28) n RETURNING id
         ) INSERT INTO risk_treatment_controls (workspace_id,risk_id,risk_revision,control_id,control_revision,linked_by_member_id)
           SELECT $1,$2,2,fixtures.id,1,'operator' FROM fixtures",
    )
    .bind(&workspace).bind(risk_id).execute(&pool).await.unwrap();
    let (status, page) = call(&app, &path, Some(&operator), None).await;
    assert_eq!(status, StatusCode::OK, "{page}");
    let rows = page["links"].as_array().unwrap();
    let before = page["nextBefore"].as_str().unwrap();
    assert_eq!(rows.len(), 30);
    assert_eq!(rows.last().unwrap()["id"], before);
    let older_path = format!("{path}?before={before}");
    assert_eq!(call(&app, &older_path, Some(&foreign), None).await, hidden);
    let (_, older) = call(&app, &older_path, Some(&operator), None).await;
    assert_eq!(older["links"], json!([first]));
    assert!(older["nextBefore"].is_null());
    let unchanged: (i64, i64) = sqlx::query_as(
        "SELECT (SELECT count(*) FROM checks WHERE workspace_id=$1),
                (SELECT count(*) FROM review_dispositions WHERE workspace_id=$1)",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(unchanged, (0, 0));
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn treatment_control_waits_for_control_edit_without_locking_risk() {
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
    let operator = sign_in(&pool, &app, &workspace, "operator", Role::Operator).await;
    let definition = json!({"workspaceId":workspace,"memberId":"operator","requestId":"control",
        "title":"Control","objective":"Review changes","scope":"Production","ownerMemberId":"operator",
        "applicability":"applicable","nextReviewOn":"2027-03-01"});
    let (status, control) = call(&app, CONTROLS, Some(&operator), Some(definition)).await;
    assert_eq!(status, StatusCode::CREATED, "{control}");
    let risk = json!({"workspaceId":workspace,"memberId":"operator","requestId":"risk",
        "title":"Missed reviews","riskStatement":"Urgent changes may bypass review.","ownerMemberId":"operator"});
    let (status, risk) = call(&app, RISKS, Some(&operator), Some(risk)).await;
    assert_eq!(status, StatusCode::CREATED, "{risk}");
    let risk_id = risk["risk"]["id"].as_str().unwrap().parse::<i64>().unwrap();
    let control_id = control["control"]["id"]
        .as_str()
        .unwrap()
        .parse::<i64>()
        .unwrap();
    let path = format!("{RISKS}/{risk_id}/treatment-controls");
    let pin = json!({"workspaceId":workspace,"memberId":"operator","expectedRiskRevision":1,
        "controlId":control_id.to_string(),"controlRevision":1});

    let mut control_edit = pool.begin().await.unwrap();
    let editor_pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *control_edit)
        .await
        .unwrap();
    sqlx::query("SELECT 1 FROM program_controls WHERE workspace_id=$1 AND id=$2 FOR UPDATE")
        .bind(&workspace)
        .bind(control_id)
        .fetch_one(&mut *control_edit)
        .await
        .unwrap();
    let pending = tokio::spawn({
        let (app, path, operator, pin) = (app.clone(), path.clone(), operator.clone(), pin.clone());
        async move { call(&app, &path, Some(&operator), Some(pin)).await }
    });
    tokio::time::timeout(std::time::Duration::from_secs(5), async {
        loop {
            let blocked: bool = sqlx::query_scalar(
                "SELECT EXISTS (SELECT 1 FROM pg_stat_activity WHERE wait_event_type='Lock'
                  AND query LIKE '%control%' AND $1=ANY(pg_blocking_pids(pid)))",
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
    .expect("the link should wait for the control edit");
    sqlx::query("SELECT 1 FROM program_risks WHERE workspace_id=$1 AND id=$2 FOR UPDATE NOWAIT")
        .bind(&workspace)
        .bind(risk_id)
        .fetch_one(&mut *control_edit)
        .await
        .expect("the risk row must remain available while the link waits for the control edit");
    control_edit.commit().await.unwrap();
    let (status, created) = tokio::time::timeout(std::time::Duration::from_secs(5), pending)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(status, StatusCode::CREATED, "{created}");
    assert_eq!(created["link"]["controlTitle"], "Control");
    assert_eq!(
        call(&app, &path, Some(&operator), Some(pin)).await,
        (StatusCode::OK, created)
    );
}

async fn raw_post(app: &Router, path: &str, cookie: &str, body: Value) -> (StatusCode, Vec<u8>) {
    let request = Request::post(path)
        .header(header::ORIGIN, ORIGIN)
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::COOKIE, cookie)
        .body(Body::from(body.to_string()))
        .unwrap();
    let response = app.clone().oneshot(request).await.unwrap();
    assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
    let status = response.status();
    let bytes = to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap()
        .to_vec();
    (status, bytes)
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn unlinking_treatment_controls_keeps_history_is_idempotent_and_refuses_other_roles() {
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
    let operator = sign_in(&pool, &app, &workspace, "operator", Role::Operator).await;
    let peer = sign_in(&pool, &app, &workspace, "peer", Role::Operator).await;
    let control_owner = sign_in(&pool, &app, &workspace, "control-owner", Role::Operator).await;
    sqlx::query(
        "UPDATE workspace_members SET presets = ARRAY['control_owner']::member_preset[]
         WHERE workspace_id = $1 AND member_id = 'control-owner'",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();
    let reviewer = sign_in(&pool, &app, &workspace, "reviewer", Role::Reviewer).await;
    let tester = sign_in(&pool, &app, &workspace, "tester", Role::Tester).await;
    let foreign = sign_in(&pool, &app, &foreign_workspace, "operator", Role::Operator).await;

    let (status, control) = call(
        &app,
        CONTROLS,
        Some(&operator),
        Some(json!({
            "workspaceId": workspace, "memberId": "operator", "requestId": "unlink-ctrl",
            "title": "Release approval", "objective": "Review releases before deploy.",
            "scope": "Production", "ownerMemberId": "operator",
            "applicability": "applicable", "nextReviewOn": "2027-03-01"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{control}");
    let control_id = control["control"]["id"].as_str().unwrap();

    let (status, control_v2) = call(
        &app,
        &format!("{CONTROLS}/{control_id}/revisions"),
        Some(&operator),
        Some(json!({
            "workspaceId": workspace, "memberId": "operator", "requestId": "unlink-ctrl-2",
            "expectedRevision": 1, "title": "Release approval v2",
            "objective": "Review releases before deploy.", "scope": "Production",
            "ownerMemberId": "operator", "applicability": "applicable",
            "nextReviewOn": "2027-03-01"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{control_v2}");

    let mut risks = Vec::new();
    for request in ["risk-a", "risk-b"] {
        let (status, created) = call(
            &app,
            RISKS,
            Some(&operator),
            Some(json!({
                "workspaceId": workspace, "memberId": "operator", "requestId": request,
                "title": format!("Risk {request}"),
                "riskStatement": "Unreviewed changes could reach production.",
                "ownerMemberId": "operator"
            })),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{created}");
        risks.push(created["risk"]["id"].as_str().unwrap().to_owned());
    }
    let [risk_a, risk_b] = &risks[..] else {
        unreachable!()
    };

    let pin_a = json!({
        "workspaceId": workspace, "memberId": "operator", "expectedRiskRevision": 1,
        "controlId": control_id, "controlRevision": 1
    });
    let (status, link_a) = call(
        &app,
        &format!("{RISKS}/{risk_a}/treatment-controls"),
        Some(&operator),
        Some(pin_a.clone()),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{link_a}");
    assert!(link_a["link"]["unlinkedAt"].is_null());
    assert!(link_a["link"]["unlinkedByMemberId"].is_null());
    assert!(link_a["link"]["unlinkedBy"].is_null());
    let link_a_id = link_a["link"]["id"].as_str().unwrap().to_owned();

    let (status, link_b) = call(
        &app,
        &format!("{RISKS}/{risk_b}/treatment-controls"),
        Some(&operator),
        Some(pin_a.clone()),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{link_b}");
    let link_b_id = link_b["link"]["id"].as_str().unwrap().to_owned();

    let unlink_a = format!("{RISKS}/{risk_a}/treatment-controls/{link_a_id}/unlink");
    let unlink_b = format!("{RISKS}/{risk_b}/treatment-controls/{link_b_id}/unlink");
    let body = |workspace: &str, member: &str, request: &str| {
        json!({"workspaceId": workspace, "memberId": member, "requestId": request})
    };
    let wrong_role = (StatusCode::FORBIDDEN, json!({"error": "role_not_allowed"}));
    for (cookie, member) in [
        (&control_owner, "control-owner"),
        (&reviewer, "reviewer"),
        (&tester, "tester"),
    ] {
        assert_eq!(
            call(
                &app,
                &unlink_a,
                Some(cookie),
                Some(body(&workspace, member, "denied"))
            )
            .await,
            wrong_role,
            "{member}"
        );
    }
    assert_eq!(
        call(
            &app,
            &unlink_a,
            Some(&peer),
            Some(body(&workspace, "operator", "mismatch"))
        )
        .await,
        (
            StatusCode::FORBIDDEN,
            json!({"error": "session_binding_mismatch"})
        )
    );
    assert_eq!(
        call(
            &app,
            &unlink_a,
            Some(&operator),
            Some(body(&workspace, "operator", "bad request id!"))
        )
        .await,
        (StatusCode::BAD_REQUEST, json!({"error": "invalid_request"}))
    );

    // Foreign workspace, nonexistent link, and another risk's link return byte-identical 404.
    let missing_unlink = raw_post(
        &app,
        &format!("{RISKS}/{risk_a}/treatment-controls/999999999/unlink"),
        &operator,
        body(&workspace, "operator", "missing"),
    )
    .await;
    let foreign_unlink = raw_post(
        &app,
        &unlink_a,
        &foreign,
        body(&foreign_workspace, "operator", "foreign"),
    )
    .await;
    let cross_risk_unlink = raw_post(
        &app,
        &format!("{RISKS}/{risk_a}/treatment-controls/{link_b_id}/unlink"),
        &operator,
        body(&workspace, "operator", "cross-risk"),
    )
    .await;
    assert_eq!(missing_unlink.0, StatusCode::NOT_FOUND);
    assert_eq!(foreign_unlink, missing_unlink);
    assert_eq!(cross_risk_unlink, missing_unlink);

    // Unlink link A and verify history fields and replay idempotency.
    let (status, ended) = call(
        &app,
        &unlink_a,
        Some(&operator),
        Some(body(&workspace, "operator", "unlink-a")),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{ended}");
    assert_eq!(ended["link"]["id"], link_a_id);
    assert!(DateTime::parse_from_rfc3339(ended["link"]["unlinkedAt"].as_str().unwrap()).is_ok());
    assert_eq!(ended["link"]["unlinkedByMemberId"], "operator");
    assert_eq!(ended["link"]["unlinkedBy"]["id"], "operator");
    assert_eq!(ended["link"]["unlinkedBy"]["active"], true);

    let (status, listed) = call(
        &app,
        &format!("{RISKS}/{risk_a}/treatment-controls"),
        Some(&operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{listed}");
    assert_eq!(listed["links"], json!([ended["link"]]));

    // Identical retry answers once with the same ended link.
    let (status, replayed) = call(
        &app,
        &unlink_a,
        Some(&operator),
        Some(body(&workspace, "operator", "unlink-a")),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{replayed}");
    assert_eq!(replayed, ended);

    // A different request ID or another operator on the already-ended link gets 409 link_already_ended.
    assert_eq!(
        call(
            &app,
            &unlink_a,
            Some(&operator),
            Some(body(&workspace, "operator", "unlink-a-second"))
        )
        .await,
        (
            StatusCode::CONFLICT,
            json!({"error": "link_already_ended"})
        )
    );
    assert_eq!(
        call(
            &app,
            &unlink_a,
            Some(&peer),
            Some(body(&workspace, "peer", "unlink-a"))
        )
        .await,
        (
            StatusCode::CONFLICT,
            json!({"error": "link_already_ended"})
        )
    );

    // Reusing the actor's unlink request ID on another link is refused (sequentially and concurrently).
    assert_eq!(
        call(
            &app,
            &unlink_b,
            Some(&operator),
            Some(body(&workspace, "operator", "unlink-a"))
        )
        .await,
        (StatusCode::CONFLICT, json!({"error": "request_id_reused"}))
    );

    let (status, link_a_v2) = call(
        &app,
        &format!("{RISKS}/{risk_a}/treatment-controls"),
        Some(&operator),
        Some(json!({
            "workspaceId": workspace, "memberId": "operator", "expectedRiskRevision": 1,
            "controlId": control_id, "controlRevision": 2
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{link_a_v2}");
    let link_a_v2_id = link_a_v2["link"]["id"].as_str().unwrap();
    let unlink_a_v2 = format!("{RISKS}/{risk_a}/treatment-controls/{link_a_v2_id}/unlink");
    let (left, right) = tokio::join!(
        call(
            &app,
            &unlink_a_v2,
            Some(&operator),
            Some(body(&workspace, "operator", "race-unlink"))
        ),
        call(
            &app,
            &unlink_b,
            Some(&operator),
            Some(body(&workspace, "operator", "race-unlink"))
        ),
    );
    let statuses = (left.0, right.0);
    assert!(
        matches!(
            statuses,
            (StatusCode::OK, StatusCode::CONFLICT) | (StatusCode::CONFLICT, StatusCode::OK)
        ),
        "{left:?} {right:?}"
    );
    let loser = if left.0 == StatusCode::CONFLICT {
        left.1
    } else {
        right.1
    };
    assert_eq!(loser, json!({"error": "request_id_reused"}));

    // Re-attaching the exact same (risk_revision, control_id, control_revision) after unlink succeeds
    // with a fresh row while preserving the ended row in history.
    let (status, reattached) = call(
        &app,
        &format!("{RISKS}/{risk_a}/treatment-controls"),
        Some(&operator),
        Some(pin_a),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{reattached}");
    assert_ne!(reattached["link"]["id"], link_a_id);
    assert!(reattached["link"]["unlinkedAt"].is_null());
    let (status, history) = call(
        &app,
        &format!("{RISKS}/{risk_a}/treatment-controls"),
        Some(&operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{history}");
    let links = history["links"].as_array().unwrap();
    assert!(links.iter().any(|item| item["id"] == reattached["link"]["id"]
        && item["unlinkedAt"].is_null()));
    assert!(links
        .iter()
        .any(|item| item["id"] == link_a_id && item["unlinkedAt"].is_string()));

    // Database constraints enforce all-or-none unlink metadata, timestamp order, and single active link.
    let reattached_id = reattached["link"]["id"]
        .as_str()
        .unwrap()
        .parse::<i64>()
        .unwrap();
    let partial = sqlx::query(
        "UPDATE risk_treatment_controls SET unlinked_at = statement_timestamp()
         WHERE workspace_id = $1 AND id = $2",
    )
    .bind(&workspace)
    .bind(reattached_id)
    .execute(&pool)
    .await
    .unwrap_err();
    assert_eq!(
        partial.as_database_error().unwrap().code().as_deref(),
        Some("23514"),
        "{partial}"
    );
    let earlier = sqlx::query(
        "UPDATE risk_treatment_controls
         SET unlinked_at = linked_at - interval '1 second',
             unlinked_by_member_id = 'operator',
             unlink_request_id = 'before-linked'
         WHERE workspace_id = $1 AND id = $2",
    )
    .bind(&workspace)
    .bind(reattached_id)
    .execute(&pool)
    .await
    .unwrap_err();
    assert_eq!(
        earlier.as_database_error().unwrap().code().as_deref(),
        Some("23514"),
        "{earlier}"
    );
    let duplicate_active = sqlx::query(
        "INSERT INTO risk_treatment_controls
             (workspace_id, risk_id, risk_revision, control_id, control_revision, linked_by_member_id)
         VALUES ($1, $2, 1, $3, 1, 'operator')",
    )
    .bind(&workspace)
    .bind(risk_a.parse::<i64>().unwrap())
    .bind(control_id.parse::<i64>().unwrap())
    .execute(&pool)
    .await
    .unwrap_err();
    assert!(
        duplicate_active
            .as_database_error()
            .unwrap()
            .is_unique_violation(),
        "{duplicate_active}"
    );
}
