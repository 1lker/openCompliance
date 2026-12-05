use super::*;

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn review_pins_submitted_custody_and_creates_one_follow_up_on_the_original_revision() {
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
    let operator = sign_in(&pool, &app, &workspace, "operator", Role::Operator).await;
    let assignee = sign_in(&pool, &app, &workspace, "assignee", Role::Operator).await;
    let successor = sign_in(&pool, &app, &workspace, "successor", Role::Operator).await;
    let auditor = sign_in(&pool, &app, &workspace, "auditor", Role::Reviewer).await;
    let foreign = sign_in(&pool, &app, &foreign_workspace, "operator", Role::Operator).await;
    sqlx::query(
        "INSERT INTO workspace_member_profiles (workspace_id, member_id, display_name)
         VALUES ($1, 'operator', 'Priya Shah')
         ON CONFLICT (workspace_id, member_id) DO UPDATE SET display_name = excluded.display_name",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();
    let mut definition = json!({"workspaceId":workspace,"memberId":"operator","requestId":"control",
        "title":"Original verification control","objective":"Review production deployments.","scope":"Original scope",
        "ownerMemberId":"operator","applicability":"applicable","nextReviewOn":"2030-03-01"});
    let (status, control) = call(&app, CONTROLS, Some(&operator), Some(definition.clone())).await;
    assert_eq!(status, StatusCode::CREATED, "{control}");
    let id = control["control"]["id"].as_str().unwrap();
    let path = format!("{CONTROLS}/{id}/evidence-requests");
    let mut issue = json!({"workspaceId":workspace,"memberId":"operator","requestId":"original-request",
        "expectedRevision":1,"assigneeMemberId":"assignee","prompt":"Provide the original custody references.","dueOn":"2030-01-02"});
    let (status, issued) = call(&app, &path, Some(&operator), Some(issue.clone())).await;
    assert_eq!(status, StatusCode::CREATED, "{issued}");
    let parent_id = issued["request"]["id"].as_str().unwrap();
    let parent_path = format!("{path}/{parent_id}");
    let review_path = format!("{parent_path}/review");
    issue["requestId"] = json!("another-open-request");
    let (status, open) = call(&app, &path, Some(&operator), Some(issue)).await;
    assert_eq!(status, StatusCode::CREATED, "{open}");
    let open_review_path = format!("{path}/{}/review", open["request"]["id"].as_str().unwrap());
    let original_custody = json!({"kind":"record","title":"First release custody","documentReference":"old-evidence",
        "documentDigest":format!("sha256:{}","a".repeat(64)),"evidenceOn":"2026-01-10"});
    let submit = json!({"workspaceId":workspace,"memberId":"assignee","requestId":"first-submission","submission":original_custody});
    let (status, submitted) = call(
        &app,
        &format!("{parent_path}/submit"),
        Some(&assignee),
        Some(submit.clone()),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{submitted}");
    let original = &submitted["request"];
    assert!(original["submission"]["manualEvidenceId"].is_null());
    assert!(original.get("review").is_none() && original.get("followsUpOn").is_none());
    definition["expectedRevision"] = json!(1);
    definition["requestId"] = json!("edit");
    definition["title"] = json!("Later verification control");
    let (status, new) = call(
        &app,
        &format!("{CONTROLS}/{id}/revisions"),
        Some(&operator),
        Some(definition),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{new}");
    crate::members::codes::revoke(&pool, &workspace, "assignee")
        .await
        .unwrap();

    let body = json!({"workspaceId":workspace,"memberId":"operator","requestId":"followup-review","attempt":1,
        "review":{"kind":"follow_up_requested","reason":"  Need a second custody record. ",
                   "followUp":{"assigneeMemberId":"successor","prompt":"  Confirm the previous deployment batch. ","dueOn":"2030-02-02"}}});
    let hidden = (StatusCode::NOT_FOUND, json!({"error":"not_found"}));
    assert_eq!(
        call(&app, &review_path, Some(&foreign), Some(body.clone())).await,
        hidden
    );
    let wrong_role = (StatusCode::FORBIDDEN, json!({"error":"role_not_allowed"}));
    assert_eq!(
        call(&app, &parent_path, Some(&auditor), None).await,
        wrong_role
    );
    assert_eq!(
        call(&app, &review_path, Some(&auditor), Some(body.clone())).await,
        wrong_role
    );
    assert_eq!(
        call(&app, &open_review_path, Some(&operator), Some(body.clone())).await,
        (
            StatusCode::CONFLICT,
            json!({"error":"evidence_request_not_submitted"})
        )
    );
    let mut changed = body.clone();
    changed["attempt"] = json!(2);
    assert_eq!(
        call(&app, &review_path, Some(&operator), Some(changed)).await,
        (
            StatusCode::CONFLICT,
            json!({"error":"evidence_submission_changed"})
        )
    );
    let mut invalid = body.clone();
    invalid["review"]["followUp"]["assigneeMemberId"] = json!("assignee");
    assert_eq!(
        call(&app, &review_path, Some(&operator), Some(invalid)).await,
        hidden
    );
    let mut invalid = body.clone();
    invalid["review"]["followUp"]["dueOn"] = json!("2020-01-01");
    assert_eq!(
        call(&app, &review_path, Some(&operator), Some(invalid)).await,
        (StatusCode::BAD_REQUEST, json!({"error":"invalid_due_date"}))
    );

    let mut normalized = body.clone();
    normalized["review"]["reason"] = json!("Need a second custody record.");
    normalized["review"]["followUp"]["prompt"] = json!("Confirm the previous deployment batch.");
    let (left, right) = tokio::join!(
        call(&app, &review_path, Some(&operator), Some(body.clone())),
        call(
            &app,
            &review_path,
            Some(&operator),
            Some(normalized.clone())
        )
    );
    assert!(
        matches!(
            (left.0, right.0),
            (StatusCode::CREATED, StatusCode::OK) | (StatusCode::OK, StatusCode::CREATED)
        ),
        "{left:?} {right:?}"
    );
    assert_eq!(left.1, right.1);
    let parent = &left.1["request"];
    assert_eq!(parent["status"], "submitted");
    // The submission is pinned; only the submitter's current membership is live.
    let pinned = |submission: &Value| {
        let mut submission = submission.clone();
        let fields = submission.as_object_mut().unwrap();
        fields.remove("submittedBy");
        fields.remove("manualEvidenceId");
        submission
    };
    assert_eq!(
        pinned(&parent["submission"]),
        pinned(&original["submission"])
    );
    assert_eq!(parent["review"]["decision"], "follow_up_requested");
    // Accepting with a follow-up records the submission as the control's evidence.
    let evidence_id = parent["review"]["manualEvidenceId"].as_str().unwrap();
    assert_eq!(parent["submission"]["manualEvidenceId"], evidence_id);
    assert_eq!(parent["review"]["reviewedByMemberId"], "operator");
    // Requester, submitter and reviewer come with their names; a member who left says so.
    let (status, named) = call(&app, &parent_path, Some(&operator), None).await;
    assert_eq!(status, StatusCode::OK, "{named}");
    let priya = json!({"id":"operator","displayName":"Priya Shah","active":true});
    assert_eq!(named["request"]["requestedBy"], priya);
    assert_eq!(named["request"]["review"]["reviewedBy"], priya);
    assert_eq!(
        named["request"]["submission"]["submittedBy"],
        json!({"id":"assignee","displayName":"","active":false})
    );
    let child_id = parent["review"]["followUpRequestId"].as_str().unwrap();
    let child_path = format!("{path}/{child_id}");
    let (status, child) = call(&app, &child_path, Some(&successor), None).await;
    assert_eq!(status, StatusCode::OK, "{child}");
    let child = &child["request"];
    assert_eq!(child["controlRevision"], 1);
    assert_eq!(child["controlTitle"], "Original verification control");
    assert_eq!(child["assigneeMemberId"], "successor");
    assert_eq!(
        child["followsUpOn"],
        json!({"requestId":parent_id,"manualEvidenceId":evidence_id})
    );
    assert_eq!(child["status"], "open");
    assert_eq!(child["prompt"], normalized["review"]["followUp"]["prompt"]);
    assert_eq!(child["dueOn"], "2030-02-02");
    assert_eq!(call(&app, &child_path, Some(&foreign), None).await, hidden);
    let mut changed = normalized.clone();
    changed["review"]["reason"] = json!("Changed reason");
    assert_eq!(
        call(&app, &review_path, Some(&operator), Some(changed.clone())).await,
        (StatusCode::CONFLICT, json!({"error":"request_id_reused"}))
    );
    changed["requestId"] = json!("second-review");
    assert_eq!(
        call(&app, &review_path, Some(&operator), Some(changed)).await,
        (
            StatusCode::CONFLICT,
            json!({"error":"evidence_request_already_reviewed"})
        )
    );
    assert_eq!(
        call(
            &app,
            &format!("{parent_path}/submit"),
            Some(&assignee),
            Some(submit)
        )
        .await,
        (
            StatusCode::UNAUTHORIZED,
            json!({"error":"sign_in_required"})
        )
    );

    let child_custody = json!({"kind":"record","title":"Follow-up custody for the old control","documentReference":"followup-evidence",
        "documentDigest":format!("sha256:{}","b".repeat(64)),"evidenceOn":"2026-01-11"});
    let child_submit = json!({"workspaceId":workspace,"memberId":"successor","requestId":"child-submission","submission":child_custody});
    let (status, child_submitted) = call(
        &app,
        &format!("{child_path}/submit"),
        Some(&successor),
        Some(child_submit),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{child_submitted}");
    let child_evidence = &child_submitted["request"]["submission"]["evidence"];
    assert_eq!(child_evidence["controlRevision"], 1);
    let accept = json!({"workspaceId":workspace,"memberId":"operator","requestId":"accept-child",
        "attempt":1,"review":{"kind":"accepted","reason":"Custody metadata is complete."}});
    let (status, accepted) = call(
        &app,
        &format!("{child_path}/review"),
        Some(&operator),
        Some(accept),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{accepted}");
    assert_eq!(accepted["request"]["review"]["decision"], "accepted");
    assert!(accepted["request"]["review"]["followUpRequestId"].is_null());
    let (_, unchanged) = call(&app, &parent_path, Some(&operator), None).await;
    assert_eq!(&unchanged["request"], parent);

    let audit = json!({"workspaceId":workspace,"memberId":"operator","requestId":"audit","title":"Original custody review",
        "reviewerMemberId":"auditor","periodFrom":"2026-01-01","accessStartsOn":"2026-01-01", "accessEndsOn":"2999-12-31", "periodUntil":"2026-02-01","selections":[],
        "manualEvidenceSelections":[{"controlId":id,"manualEvidenceId":evidence_id}]});
    let (status, engagement) =
        call(&app, "/api/audit-engagements", Some(&operator), Some(audit)).await;
    assert_eq!(status, StatusCode::CREATED, "{engagement}");
    let release = format!(
        "/api/audit-engagements/{}/release",
        engagement["id"].as_str().unwrap()
    );
    let binding = json!({"workspaceId":workspace,"memberId":"operator"});
    assert_eq!(
        call(&app, &release, Some(&operator), Some(binding)).await.0,
        StatusCode::OK
    );
    let export = format!(
        "/api/audit-engagements/{}/export",
        engagement["id"].as_str().unwrap()
    );
    let (status, package) = call(
        &app,
        &export,
        Some(&auditor),
        Some(json!({"workspaceId":workspace,"memberId":"auditor"})),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{package}");
    assert!(package.to_string().contains("old-evidence"));
    assert!(!package.to_string().contains("followup-evidence"));
    assert!(!package.to_string().contains("Need a second custody record"));
    let counts:(i64,i64,i64)=sqlx::query_as(
        "SELECT (SELECT count(*) FROM control_evidence_requests WHERE workspace_id=$1),
                (SELECT count(*) FROM control_evidence_request_reviews WHERE workspace_id=$1),
                (SELECT count(*) FROM access_events WHERE workspace_id=$1 AND kind='control_evidence_submission_reviewed')",
    ).bind(&workspace).fetch_one(&pool).await.unwrap();
    assert_eq!(counts, (3, 2, 2));
}
