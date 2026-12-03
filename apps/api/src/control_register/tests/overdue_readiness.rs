use chrono::Days;

use super::*;

const READINESS: &str = "/api/workspace/readiness/evidence-requests";

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn overdue_readiness_counts_open_pinned_work_and_pages_across_control_ties() {
    let pool = PgPool::connect(
        &std::env::var("OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL").unwrap(),
    )
    .await
    .unwrap();
    sqlx::migrate!().run(&pool).await.unwrap();
    let workspace = access::random_token().unwrap();
    let beta = access::random_token().unwrap();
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
    let _peer = sign_in(&pool, &app, &workspace, "peer", Role::Operator).await;
    let _retired = sign_in(&pool, &app, &workspace, "retired", Role::Operator).await;
    let reviewer = sign_in(&pool, &app, &workspace, "reviewer", Role::Reviewer).await;
    let tester = sign_in(&pool, &app, &workspace, "tester", Role::Tester).await;
    let participant = sign_in(&pool, &app, &workspace, "participant", Role::Participant).await;
    let foreign = sign_in(&pool, &app, &beta, "operator", Role::Operator).await;
    let today: NaiveDate =
        sqlx::query_scalar("SELECT (statement_timestamp() AT TIME ZONE 'UTC')::date")
            .fetch_one(&pool)
            .await
            .unwrap();
    let yesterday = today.checked_sub_days(Days::new(1)).unwrap();
    let earlier = today.checked_sub_days(Days::new(2)).unwrap();

    let mut definition = json!({"workspaceId":workspace,"memberId":"operator","requestId":"primary-control",
        "title":"Original readiness scope","objective":"Check deployments.","scope":"Original production path",
        "ownerMemberId":"operator","applicability":"applicable","nextReviewOn":"2030-01-02"});
    let (status, first) = call(&app, CONTROLS, Some(&operator), Some(definition.clone())).await;
    assert_eq!(status, StatusCode::CREATED, "{first}");
    let first_id = first["control"]["id"].as_str().unwrap();
    let first_number = first_id.parse::<i64>().unwrap();
    let path = format!("{CONTROLS}/{first_id}/evidence-requests");
    let mut secondary = definition.clone();
    secondary["requestId"] = json!("secondary-control");
    secondary["title"] = json!("Other readiness control");
    let (status, second) = call(&app, CONTROLS, Some(&operator), Some(secondary)).await;
    assert_eq!(status, StatusCode::CREATED, "{second}");
    let second_id = second["control"]["id"].as_str().unwrap();
    let second_number = second_id.parse::<i64>().unwrap();
    let original = json!({"workspaceId":workspace,"memberId":"operator","requestId":"overdue-open","expectedRevision":1,
        "assigneeMemberId":"operator","prompt":"Collect the original deployment evidence.","dueOn":today});
    let (status, open) = call(&app, &path, Some(&operator), Some(original.clone())).await;
    assert_eq!(status, StatusCode::CREATED, "{open}");
    let open_id = open["request"]["id"].as_str().unwrap();
    let mut due_today = original.clone();
    due_today["requestId"] = json!("due-today");
    let (status, due) = call(&app, &path, Some(&operator), Some(due_today)).await;
    assert_eq!(status, StatusCode::CREATED, "{due}");
    let mut parent_input = original.clone();
    parent_input["requestId"] = json!("reviewed-parent");
    let (status, parent) = call(&app, &path, Some(&operator), Some(parent_input)).await;
    assert_eq!(status, StatusCode::CREATED, "{parent}");
    let parent_id = parent["request"]["id"].as_str().unwrap();
    let submission = json!({"workspaceId":workspace,"memberId":"operator","requestId":"parent-submission",
        "submission":{"kind":"record","title":"Parent custody record","documentReference":"private-parent-document",
                      "documentDigest":format!("sha256:{}","a".repeat(64)),"evidenceOn":"2026-01-10"}});
    let (status, submitted) = call(
        &app,
        &format!("{path}/{parent_id}/submit"),
        Some(&operator),
        Some(submission.clone()),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{submitted}");
    let evidence_id = submitted["request"]["submission"]["evidence"]["id"]
        .as_str()
        .unwrap();
    definition["requestId"] = json!("changed-control");
    definition["expectedRevision"] = json!(1);
    definition["title"] = json!("Later readiness scope");
    let (status, revised) = call(
        &app,
        &format!("{CONTROLS}/{first_id}/revisions"),
        Some(&operator),
        Some(definition.clone()),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{revised}");
    let review = json!({"workspaceId":workspace,"memberId":"operator","requestId":"follow-up-review","manualEvidenceId":evidence_id,
        "review":{"kind":"follow_up_requested","reason":"Provide supplementary evidence.",
            "followUp":{"assigneeMemberId":"operator","prompt":"Follow up on the original control revision.","dueOn":today}}});
    let (status, reviewed) = call(
        &app,
        &format!("{path}/{parent_id}/review"),
        Some(&operator),
        Some(review),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{reviewed}");
    let follow_up = reviewed["request"]["review"]["followUpRequestId"]
        .as_str()
        .unwrap();
    let historical_ids = [open_id, parent_id, follow_up].map(|id| id.parse::<i64>().unwrap());
    sqlx::query("UPDATE control_evidence_requests SET due_on=$3 WHERE workspace_id=$1 AND control_id=$2 AND id=ANY($4)")
        .bind(&workspace).bind(first_number).bind(yesterday).bind(historical_ids.as_slice()).execute(&pool).await.unwrap();

    sqlx::query(
        "INSERT INTO control_evidence_requests (workspace_id,control_id,id,control_revision,assignee_member_id,prompt,due_on,requested_by_member_id,request_id)
         OVERRIDING SYSTEM VALUE SELECT $1,$2,n,1,'operator','Due queue fixture ' || n,$3,'operator','queue-' || n
         FROM generate_series(100,126) n",
    ).bind(&workspace).bind(first_number).bind(yesterday).execute(&pool).await.unwrap();
    // The primary key is workspace/control/id, so the cursor must retain control ID at an exact tie.
    sqlx::query(
        "INSERT INTO control_evidence_requests (workspace_id,control_id,id,control_revision,assignee_member_id,prompt,due_on,requested_by_member_id,request_id)
         OVERRIDING SYSTEM VALUE VALUES
         ($1,$2,9000,1,'operator','First cursor tie',$4,'operator','tie-a'),
         ($1,$3,9000,1,'operator','Second cursor tie',$4,'operator','tie-b'),
         ($1,$2,9001,1,'peer','Peer due work',$5,'operator','peer-due'),
         ($1,$2,9002,1,'retired','Inactive assignee work',$5,'operator','inactive-due')",
    ).bind(&workspace).bind(first_number).bind(second_number).bind(yesterday).bind(earlier).execute(&pool).await.unwrap();
    access::revoke(&pool, &workspace, "retired").await.unwrap();

    let (status, mine) = call(&app, READINESS, Some(&operator), None).await;
    assert_eq!(status, StatusCode::OK, "{mine}");
    assert_eq!(mine["asOf"], json!(today));
    assert_eq!(mine["scope"], "mine");
    assert_eq!(mine["totalOverdue"], 31);
    let rows = mine["requests"].as_array().unwrap();
    assert_eq!(rows.len(), 30);
    assert!(
        rows.iter()
            .all(|row| row["assigneeMemberId"] == "operator" && row["assigneeActive"] == true)
    );
    assert!(rows.iter().all(|row| row.get("submission").is_none()
        && row.get("review").is_none()
        && row.get("documentReference").is_none()
        && row.get("outcome").is_none()));
    assert!(
        !rows
            .iter()
            .any(|row| row["id"] == parent_id || row["id"] == due["request"]["id"])
    );
    let historical = rows.iter().find(|row| row["id"] == follow_up).unwrap();
    assert_eq!(historical["controlRevision"], 1);
    assert_eq!(historical["controlTitle"], "Original readiness scope");
    assert_eq!(
        historical["prompt"],
        "Follow up on the original control revision."
    );
    let (_, direct) = call(&app, &format!("{path}/{follow_up}"), Some(&operator), None).await;
    assert_eq!(
        historical["controlTitle"],
        direct["request"]["controlTitle"]
    );
    assert_eq!(historical["id"], direct["request"]["id"]);
    assert_eq!(
        mine["nextAfter"],
        json!({"dueOn":yesterday,"id":"9000","controlId":first_id})
    );
    let after =
        format!("{READINESS}?afterDueOn={yesterday}&afterId=9000&afterControlId={first_id}");
    let (status, tail) = call(&app, &after, Some(&operator), None).await;
    assert_eq!(status, StatusCode::OK, "{tail}");
    assert_eq!(tail["totalOverdue"], 31);
    assert_eq!(tail["requests"].as_array().unwrap().len(), 1);
    assert_eq!(tail["requests"][0]["id"], "9000");
    assert_eq!(tail["requests"][0]["controlId"], second_id);
    assert!(tail["nextAfter"].is_null());
    let (status, all) = call(
        &app,
        &format!("{READINESS}?scope=all"),
        Some(&operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{all}");
    assert_eq!(all["scope"], "all");
    assert_eq!(all["totalOverdue"], 33);
    assert_eq!(all["requests"][0]["assigneeMemberId"], "peer");
    assert_eq!(all["requests"][1]["assigneeMemberId"], "retired");
    assert_eq!(all["requests"][1]["assigneeActive"], false);
    let (_, other) = call(
        &app,
        &format!("{READINESS}?scope=all"),
        Some(&foreign),
        None,
    )
    .await;
    assert_eq!(other["totalOverdue"], 0);
    assert_eq!(other["requests"], json!([]));
    assert_eq!(other["asOf"], json!(today));
    for cookie in [&reviewer, &tester, &participant] {
        assert_eq!(
            call(&app, READINESS, Some(cookie), None).await,
            (StatusCode::NOT_FOUND, json!({"error":"not_found"}))
        );
        assert_eq!(
            call(&app, &format!("{READINESS}?scope=all"), Some(cookie), None).await,
            (StatusCode::NOT_FOUND, json!({"error":"not_found"}))
        );
    }
    for invalid_cursor in [
        "afterId=9000",
        "afterDueOn=2026-01-01&afterId=01&afterControlId=1",
        "scope=workspace",
    ] {
        assert_eq!(
            call(
                &app,
                &format!("{READINESS}?{invalid_cursor}"),
                Some(&operator),
                None
            )
            .await,
            (StatusCode::BAD_REQUEST, json!({"error":"invalid_request"}))
        );
    }
    let mut close = submission;
    close["requestId"] = json!("close-overdue");
    assert_eq!(
        call(
            &app,
            &format!("{path}/{open_id}/submit"),
            Some(&operator),
            Some(close)
        )
        .await
        .0,
        StatusCode::CREATED
    );
    let (_, after_submission) = call(&app, READINESS, Some(&operator), None).await;
    assert_eq!(after_submission["totalOverdue"], 30);
    assert!(
        !after_submission["requests"]
            .as_array()
            .unwrap()
            .iter()
            .any(|row| row["id"] == open_id)
    );
    assert!(after_submission["nextAfter"].is_null());
}
