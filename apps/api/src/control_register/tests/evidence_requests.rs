use super::*;

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn assigned_evidence_requests_preserve_old_scope_and_accept_one_custody_submission() {
    let pool = crate::test_support::connect_and_migrate_env(
        "OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL",
    )
    .await;
    let workspace = access::random_token().unwrap();
    let foreign_workspace = access::random_token().unwrap();
    let app = crate::handoff_package::signed_app(
        AppState {
            pool: pool.clone(),
            evidence_store: None,
            access: AccessPolicy::new(ORIGIN, false, false).unwrap(),
            oidc: None,
            github: None,
        },
        Path::new("unused"),
    );
    let issuer = sign_in(&pool, &app, &workspace, "issuer", Role::Operator).await;
    let assignee = sign_in(&pool, &app, &workspace, "assignee", Role::Operator).await;
    let reviewer = sign_in(&pool, &app, &workspace, "reviewer", Role::Reviewer).await;
    let foreign = sign_in(&pool, &app, &foreign_workspace, "assignee", Role::Operator).await;
    let mut definition = json!({"workspaceId":workspace,"memberId":"issuer","requestId":"control",
        "title":"Original release verification","objective":"Verify production releases.","scope":"Original production scope",
        "ownerMemberId":"issuer","applicability":"applicable","nextReviewOn":"2028-01-01"});
    let (status, initial) = call(&app, CONTROLS, Some(&issuer), Some(definition.clone())).await;
    assert_eq!(status, StatusCode::CREATED, "{initial}");
    let control = initial["control"]["id"].as_str().unwrap();
    let path = format!("{CONTROLS}/{control}/evidence-requests");
    let manual = format!("{CONTROLS}/{control}/manual-evidence");
    let custody = json!({"workspaceId":workspace,"memberId":"issuer","requestId":"original-custody","expectedRevision":1,
        "title":"Original evidence","documentReference":"custodian-original","documentDigest":format!("sha256:{}","a".repeat(64)),
        "evidenceOn":"2026-01-10"});
    let (status, prior) = call(&app, &manual, Some(&issuer), Some(custody.clone())).await;
    assert_eq!(status, StatusCode::CREATED, "{prior}");
    let mut beta = definition.clone();
    beta["workspaceId"] = json!(foreign_workspace);
    beta["memberId"] = json!("assignee");
    beta["ownerMemberId"] = json!("assignee");
    let (status, foreign_control) = call(&app, CONTROLS, Some(&foreign), Some(beta)).await;
    assert_eq!(status, StatusCode::CREATED, "{foreign_control}");
    let mut beta_evidence = custody.clone();
    beta_evidence["workspaceId"] = json!(foreign_workspace);
    beta_evidence["memberId"] = json!("assignee");
    let beta_manual = format!(
        "{CONTROLS}/{}/manual-evidence",
        foreign_control["control"]["id"].as_str().unwrap()
    );
    let (status, beta_evidence) =
        call(&app, &beta_manual, Some(&foreign), Some(beta_evidence)).await;
    assert_eq!(status, StatusCode::CREATED, "{beta_evidence}");
    let utc_today: NaiveDate =
        sqlx::query_scalar("SELECT (statement_timestamp() AT TIME ZONE 'UTC')::date")
            .fetch_one(&pool)
            .await
            .unwrap();
    let create = json!({"workspaceId":workspace,"memberId":"issuer","requestId":"request-existing","expectedRevision":1,
        "assigneeMemberId":"assignee","prompt":"  Send the original release record. ","dueOn":utc_today});
    let hidden = (StatusCode::NOT_FOUND, json!({"error":"not_found"}));
    let wrong_role = (StatusCode::FORBIDDEN, json!({"error":"role_not_allowed"}));
    assert_eq!(call(&app, &path, Some(&reviewer), None).await, wrong_role);
    assert_eq!(call(&app, &path, Some(&foreign), None).await, hidden);
    let mut invalid_assignee = create.clone();
    invalid_assignee["assigneeMemberId"] = json!("reviewer");
    assert_eq!(
        call(&app, &path, Some(&issuer), Some(invalid_assignee)).await,
        (
            StatusCode::UNPROCESSABLE_ENTITY,
            json!({"error":"evidence_request_assignee_role_not_allowed"})
        )
    );
    let mut elapsed = create.clone();
    elapsed["dueOn"] = json!("2020-01-01");
    assert_eq!(
        call(&app, &path, Some(&issuer), Some(elapsed)).await,
        (StatusCode::BAD_REQUEST, json!({"error":"invalid_due_date"}))
    );
    let mut normalized = create.clone();
    normalized["prompt"] = json!("Send the original release record.");
    let (left, right) = tokio::join!(
        call(&app, &path, Some(&issuer), Some(create.clone())),
        call(&app, &path, Some(&issuer), Some(normalized))
    );
    assert!(
        matches!(
            (left.0, right.0),
            (StatusCode::CREATED, StatusCode::OK) | (StatusCode::OK, StatusCode::CREATED)
        ),
        "{left:?} {right:?}"
    );
    assert_eq!(left.1, right.1);
    let first = left.1["request"].clone();
    assert_eq!(first["overdue"], false);
    assert_eq!(first["status"], "open");
    assert!(first["submission"].is_null());
    assert_eq!(first["controlTitle"], initial["control"]["title"]);
    let mut second_input = create.clone();
    second_input["requestId"] = json!("request-new");
    let (status, second) = call(&app, &path, Some(&issuer), Some(second_input)).await;
    assert_eq!(status, StatusCode::CREATED, "{second}");
    // Each request tells its assignee once, also when its creation is repeated, and nobody else.
    let told: Vec<(String, Value)> = sqlx::query_as(
        "SELECT target_id, recipient_scope FROM notification_events
         WHERE workspace_id = $1 AND event_kind = 'assignment' ORDER BY id",
    )
    .bind(&workspace)
    .fetch_all(&pool)
    .await
    .unwrap();
    let assignee_only = json!({"kind":"members","ids":["assignee"]});
    assert_eq!(
        told,
        [&first, &second["request"]].map(|request| (
            request["id"].as_str().unwrap().to_owned(),
            assignee_only.clone()
        ))
    );
    let second_id = second["request"]["id"].as_str().unwrap();
    sqlx::query("UPDATE control_evidence_requests SET due_on=(statement_timestamp() AT TIME ZONE 'UTC')::date - 1 WHERE workspace_id=$1 AND control_id=$2 AND id=$3")
        .bind(&workspace).bind(control.parse::<i64>().unwrap()).bind(second_id.parse::<i64>().unwrap()).execute(&pool).await.unwrap();
    let (_, due) = call(&app, &path, Some(&assignee), None).await;
    assert_eq!(due["requests"][0]["overdue"], true);

    definition["requestId"] = json!("second-control-revision");
    definition["expectedRevision"] = json!(1);
    definition["title"] = json!("Later release verification");
    let (status, revised) = call(
        &app,
        &format!("{CONTROLS}/{control}/revisions"),
        Some(&issuer),
        Some(definition),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{revised}");
    let mut old_manual = custody.clone();
    old_manual["requestId"] = json!("standalone-stale");
    assert_eq!(
        call(&app, &manual, Some(&issuer), Some(old_manual.clone())).await,
        (StatusCode::CONFLICT, json!({"error":"revision_changed"}))
    );
    old_manual["expectedRevision"] = json!(2);
    let (status, newer) = call(&app, &manual, Some(&issuer), Some(old_manual)).await;
    assert_eq!(status, StatusCode::CREATED, "{newer}");
    assert_eq!(
        call(&app, &path, Some(&issuer), Some(create.clone())).await,
        (StatusCode::OK, left.1)
    );
    let first_id = first["id"].as_str().unwrap();
    let submit_first = format!("{path}/{first_id}/submit");
    let first_submit = json!({"workspaceId":workspace,"memberId":"assignee","requestId":"submit-existing",
        "submission":{"kind":"existing","manualEvidenceId":prior["evidence"]["id"]}});
    let mut mismatched = first_submit.clone();
    mismatched["memberId"] = json!("issuer");
    assert_eq!(
        call(&app, &submit_first, Some(&issuer), Some(mismatched)).await,
        (
            StatusCode::FORBIDDEN,
            json!({"error":"evidence_request_assignee_required"})
        )
    );
    for invalid_id in [&newer["evidence"]["id"], &beta_evidence["evidence"]["id"]] {
        let mut denied = first_submit.clone();
        denied["submission"]["manualEvidenceId"] = invalid_id.clone();
        assert_eq!(
            call(&app, &submit_first, Some(&assignee), Some(denied)).await,
            hidden
        );
    }
    let (status, linked) = call(
        &app,
        &submit_first,
        Some(&assignee),
        Some(first_submit.clone()),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{linked}");
    assert_eq!(linked["request"]["controlRevision"], 1);
    assert_eq!(
        linked["request"]["controlTitle"],
        "Original release verification"
    );
    assert_eq!(linked["request"]["status"], "submitted");
    let chosen = &linked["request"]["submission"];
    assert_eq!(chosen["manualEvidenceId"], prior["evidence"]["id"]);
    for field in [
        "title",
        "documentReference",
        "documentDigest",
        "evidenceOn",
        "recordedAt",
    ] {
        assert_eq!(
            chosen["evidence"][field], prior["evidence"][field],
            "{field}"
        );
    }
    assert_eq!(
        linked["request"]["submission"]["submittedByMemberId"],
        "assignee"
    );
    assert_eq!(
        call(&app, &submit_first, Some(&assignee), Some(first_submit)).await,
        (StatusCode::OK, linked)
    );

    let submit_second = format!("{path}/{second_id}/submit");
    let record = json!({"workspaceId":workspace,"memberId":"assignee","requestId":"submit-new",
        "submission":{"kind":"record","title":"  Fresh custody metadata for original scope  ",
            "documentReference":"custodian-fresh","documentDigest":format!("sha256:{}","b".repeat(64)),"evidenceOn":"2026-01-11"}});
    let (left, right) = tokio::join!(
        call(&app, &submit_second, Some(&assignee), Some(record.clone())),
        call(&app, &submit_second, Some(&assignee), Some(record.clone()))
    );
    assert!(
        matches!(
            (left.0, right.0),
            (StatusCode::CREATED, StatusCode::OK) | (StatusCode::OK, StatusCode::CREATED)
        ),
        "{left:?} {right:?}"
    );
    assert_eq!(left.1, right.1);
    let submitted = &left.1["request"];
    assert_eq!(submitted["controlRevision"], 1);
    assert_eq!(submitted["submission"]["evidence"]["controlRevision"], 1);
    assert_eq!(submitted["submission"]["submittedByMemberId"], "assignee");
    assert!(submitted["submission"]["manualEvidenceId"].is_null());
    assert_eq!(
        submitted["submission"]["evidence"]["title"],
        "Fresh custody metadata for original scope"
    );
    assert_eq!(submitted["overdue"], false);
    assert_eq!(submitted["status"], "submitted");
    let mut changed = record;
    changed["submission"]["title"] = json!("Other metadata");
    assert_eq!(
        call(&app, &submit_second, Some(&assignee), Some(changed.clone())).await,
        (StatusCode::CONFLICT, json!({"error":"request_id_reused"}))
    );
    changed["requestId"] = json!("different-submission");
    assert_eq!(
        call(&app, &submit_second, Some(&assignee), Some(changed.clone())).await,
        (
            StatusCode::CONFLICT,
            json!({"error":"evidence_request_already_submitted"})
        )
    );

    // Accepted by another member, the submission becomes the control's evidence.
    let (status, accepted) = call(
        &app,
        &format!("{path}/{second_id}/review"),
        Some(&issuer),
        Some(
            json!({"workspaceId":workspace,"memberId":"issuer","requestId":"accept-new","attempt":1,
            "review":{"kind":"accepted","reason":"Custody metadata is complete."}}),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{accepted}");
    let evidence_id = accepted["request"]["review"]["manualEvidenceId"]
        .as_str()
        .unwrap();
    let audit = json!({"workspaceId":workspace,"memberId":"issuer","requestId":"review-custody","title":"Custody review",
        "reviewerMemberId":"reviewer","periodFrom":"2026-01-01","accessStartsOn":"2026-01-01", "accessEndsOn":"2999-12-31", "periodUntil":"2026-02-01","selections":[],
        "manualEvidenceSelections":[{"controlId":control,"manualEvidenceId":evidence_id}]});
    let (status, engagement) =
        call(&app, "/api/audit-engagements", Some(&issuer), Some(audit)).await;
    assert_eq!(status, StatusCode::CREATED, "{engagement}");
    let release = format!(
        "/api/audit-engagements/{}/release",
        engagement["id"].as_str().unwrap()
    );
    let binding = json!({"workspaceId":workspace,"memberId":"issuer"});
    assert_eq!(
        call(&app, &release, Some(&issuer), Some(binding)).await.0,
        StatusCode::OK
    );
    assert_eq!(call(&app, &path, Some(&reviewer), None).await, wrong_role);
    let export = format!(
        "/api/audit-engagements/{}/export",
        engagement["id"].as_str().unwrap()
    );
    let (status, package) = call(
        &app,
        &export,
        Some(&reviewer),
        Some(json!({"workspaceId":workspace,"memberId":"reviewer"})),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{package}");
    assert!(package.to_string().contains("custodian-fresh"));
    assert!(
        !package
            .to_string()
            .contains("Send the original release record")
    );
    assert!(!package.to_string().contains("custodian-original"));

    crate::members::codes::revoke(&pool, &workspace, "assignee")
        .await
        .unwrap();
    assert_eq!(
        call(&app, &submit_second, Some(&assignee), Some(changed)).await,
        (
            StatusCode::UNAUTHORIZED,
            json!({"error":"sign_in_required"})
        )
    );
    let (status, retained) = call(&app, &path, Some(&issuer), Some(create)).await;
    assert_eq!(status, StatusCode::OK, "{retained}");
    assert!(!retained["request"]["assigneeActive"].as_bool().unwrap());
    let counts:(i64,i64,i64)=sqlx::query_as(
        "SELECT (SELECT count(*) FROM control_manual_evidence WHERE workspace_id=$1),
              (SELECT count(*) FROM access_events WHERE workspace_id=$1 AND kind='control_evidence_requested'),
              (SELECT count(*) FROM access_events WHERE workspace_id=$1 AND kind='control_evidence_submitted')",
    ).bind(&workspace).fetch_one(&pool).await.unwrap();
    assert_eq!(counts, (3, 2, 2));
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn bulk_evidence_requests_creates_for_selected_controls_and_replays_idempotently() {
    let pool = crate::test_support::connect_and_migrate_env(
        "OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL",
    )
    .await;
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
    let workspace = access::random_token().unwrap();
    let foreign_workspace = access::random_token().unwrap();
    let manager = sign_in(&pool, &app, &workspace, "manager", Role::Operator).await;
    let owner_only = sign_in(&pool, &app, &workspace, "owner_only", Role::Operator).await;
    sqlx::query(
        "UPDATE workspace_members SET presets = $3 WHERE workspace_id = $1 AND member_id = $2",
    )
    .bind(&workspace)
    .bind("owner_only")
    .bind(&[crate::capabilities::Preset::ControlOwner][..])
    .execute(&pool)
    .await
    .unwrap();
    let _assignee = sign_in(&pool, &app, &workspace, "assignee", Role::Participant).await;
    let foreign_op = sign_in(&pool, &app, &foreign_workspace, "foreign", Role::Operator).await;

    let make = |ws: &str, actor: &str, req: &str, title: &str| {
        json!({
            "workspaceId": ws,
            "memberId": actor,
            "requestId": req,
            "title": title,
            "objective": "Keep evidence up to date.",
            "scope": "Production",
            "ownerMemberId": actor,
            "applicability": "applicable",
            "nextReviewOn": "2028-01-01",
        })
    };
    let (_, c1) = call(
        &app,
        CONTROLS,
        Some(&manager),
        Some(make(&workspace, "manager", "bulk-c1", "Control one")),
    )
    .await;
    let (_, c2) = call(
        &app,
        CONTROLS,
        Some(&manager),
        Some(make(&workspace, "manager", "bulk-c2", "Control two")),
    )
    .await;
    let (_, foreign_c) = call(
        &app,
        CONTROLS,
        Some(&foreign_op),
        Some(make(
            &foreign_workspace,
            "foreign",
            "bulk-fc1",
            "Foreign control",
        )),
    )
    .await;
    let id1 = c1["control"]["id"].as_str().unwrap().to_owned();
    let id2 = c2["control"]["id"].as_str().unwrap().to_owned();
    let foreign_id = foreign_c["control"]["id"].as_str().unwrap().to_owned();

    let bulk_path = format!("{CONTROLS}/evidence-requests");
    let body = json!({
        "workspaceId": workspace,
        "memberId": "manager",
        "requestId": "bulk-ev-1",
        "controlIds": [id1, id2],
        "assigneeMemberId": "assignee",
        "prompt": "Upload the latest quarterly export.",
        "dueOn": "2999-12-31",
    });

    // Control owner without MANAGE_PROGRAM is refused with 403.
    let mut owner_body = body.clone();
    owner_body["memberId"] = json!("owner_only");
    owner_body["requestId"] = json!("bulk-ev-denied");
    let (status, denied) = call(&app, &bulk_path, Some(&owner_only), Some(owner_body)).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{denied}");

    // Foreign workspace control in batch returns 404 atomically with zero requests inserted.
    let mut cross_tenant = body.clone();
    cross_tenant["requestId"] = json!("bulk-ev-foreign");
    cross_tenant["controlIds"] = json!([id1, foreign_id]);
    let (status, missing) = call(&app, &bulk_path, Some(&manager), Some(cross_tenant)).await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{missing}");

    // Compliance manager creates requests for both controls atomically.
    let (status, created) = call(&app, &bulk_path, Some(&manager), Some(body.clone())).await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let created_list = created["requests"].as_array().unwrap();
    assert_eq!(created_list.len(), 2);
    assert_eq!(created_list[0]["controlId"], id1);
    assert_eq!(created_list[1]["controlId"], id2);

    // Exact retry replays 200 OK with the same request IDs.
    let (status, replayed) = call(&app, &bulk_path, Some(&manager), Some(body.clone())).await;
    assert_eq!(status, StatusCode::OK, "{replayed}");
    assert_eq!(replayed["requests"][0]["id"], created_list[0]["id"]);
    assert_eq!(replayed["requests"][1]["id"], created_list[1]["id"]);

    // Reusing requestId with a different control set or prompt returns 409 request_id_reused.
    let mut reused = body;
    reused["prompt"] = json!("Different prompt");
    let (status, conflict) = call(&app, &bulk_path, Some(&manager), Some(reused)).await;
    assert_eq!(status, StatusCode::CONFLICT, "{conflict}");
    assert_eq!(conflict, json!({"error": "request_id_reused"}));

    let events: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM access_events
         WHERE workspace_id = $1 AND kind = 'control_evidence_requested'",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(events, 2);
}
