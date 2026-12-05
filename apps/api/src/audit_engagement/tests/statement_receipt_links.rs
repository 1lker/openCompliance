use super::*;

const STATEMENTS: &str = "/api/program/applicability-statements";

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn statement_receipt_links_require_both_frozen_membership_and_exact_engagement_selection() {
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
    let other_workspace = access::random_token().unwrap();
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
    let reviewer = sign_in(&app, &pool, &workspace, "auditor", Role::Reviewer, None).await;
    let outsider = sign_in(&app, &pool, &workspace, "outsider", Role::Reviewer, None).await;
    let foreign = sign_in(
        &app,
        &pool,
        &other_workspace,
        "operator",
        Role::Operator,
        None,
    )
    .await;
    let definition = json!({"workspaceId":workspace,"memberId":"operator","requestId":"control",
        "title":"Deployments","objective":"Confirm review","scope":"Production","ownerMemberId":"operator",
        "applicability":"applicable","nextReviewOn":"2027-02-01"});
    let (status, record) = call(&app, "/api/controls", &operator, Some(definition.clone())).await;
    assert_eq!(status, StatusCode::CREATED, "{record}");
    let control = record["control"]["id"].as_str().unwrap();
    let path = format!("/api/controls/{control}/evidence-links");
    sqlx::query(
        "INSERT INTO checks (workspace_id,id,title,description,repository,checked_at,status,rule)
        SELECT $1,id,id,'Fixture','manual/test','2026-01-08','passed','Fixture'
        FROM unnest(ARRAY['selected','unselected','late']) id",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();
    let selected = check_selection(&app, &operator, "selected").await;
    let unselected = check_selection(&app, &operator, "unselected").await;
    let late = check_selection(&app, &operator, "late").await;
    let link_body = |selection: &Value| {
        json!({"workspaceId":workspace,"memberId":"operator","expectedRevision":1,
        "checkId":selection["checkId"],"evidenceRevisionDigest":selection["evidenceRevisionDigest"]})
    };
    let (status, linked) = call(&app, &path, &operator, Some(link_body(&selected))).await;
    assert_eq!(status, StatusCode::CREATED, "{linked}");
    assert_eq!(
        call(&app, &path, &operator, Some(link_body(&unselected)))
            .await
            .0,
        StatusCode::CREATED
    );
    // The same receipt is linked on revision 2 of another control; the statement selects revision 1.
    let mut second_definition = definition;
    second_definition["requestId"] = json!("other-control");
    let (status, other) = call(
        &app,
        "/api/controls",
        &operator,
        Some(second_definition.clone()),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{other}");
    let other_control = other["control"]["id"].as_str().unwrap();
    second_definition["requestId"] = json!("other-revision");
    second_definition["expectedRevision"] = json!(1);
    second_definition["title"] = json!("Other revision");
    let (status, revision) = call(
        &app,
        &format!("/api/controls/{other_control}/revisions"),
        &operator,
        Some(second_definition),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{revision}");
    let mut other_link = link_body(&selected);
    other_link["expectedRevision"] = json!(2);
    assert_eq!(
        call(
            &app,
            &format!("/api/controls/{other_control}/evidence-links"),
            &operator,
            Some(other_link)
        )
        .await
        .0,
        StatusCode::CREATED
    );
    let draft = json!({"workspaceId":workspace,"memberId":"operator","requestId":"statement","title":"Frozen links",
        "entries":[{"controlId":control,"controlRevision":1},{"controlId":other_control,"controlRevision":1}]});
    let (status, saved) = call(&app, STATEMENTS, &operator, Some(draft.clone())).await;
    assert_eq!(status, StatusCode::CREATED, "{saved}");
    let statement = &saved["statement"]["id"];
    let operator_binding = json!({"workspaceId":workspace,"memberId":"operator"});
    let reviewer_binding = json!({"workspaceId":workspace,"memberId":"auditor"});
    let export_statement = format!("{STATEMENTS}/{}/export", statement.as_str().unwrap());
    let before = send(
        &app,
        &export_statement,
        Some(&operator),
        Some(operator_binding.clone()),
    )
    .await;
    assert_eq!(before.status(), StatusCode::OK);
    let before = to_bytes(before.into_body(), 128 * 1024).await.unwrap();
    let engagement = |request: &str, checks: Vec<Value>| {
        json!({"workspaceId":workspace,"memberId":"operator",
        "requestId":request,"title":"Audit","reviewerMemberId":"auditor","periodFrom":"2026-01-01","accessStartsOn":"2026-01-01", "accessEndsOn":"2999-12-31", "periodUntil":"2026-02-01",
        "applicabilityStatementId":statement,"selections":checks})
    };
    let handoff =
        |response: &Value| format!("{ENGAGEMENTS}/{}/export", response["id"].as_str().unwrap());
    let (status, granted) = call(
        &app,
        ENGAGEMENTS,
        &operator,
        Some(engagement("granted", vec![selected.clone(), late.clone()])),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{granted}");
    release(&app, &operator, &granted).await;
    let granted_path = handoff(&granted);
    let (status, original) = call(
        &app,
        &granted_path,
        &reviewer,
        Some(reviewer_binding.clone()),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{original}");
    assert_eq!(
        original["statementReceiptLinks"],
        json!([{"controlId":control,"controlRevision":1,
        "linkId":linked["link"]["id"],"checkId":"selected","evidenceRevisionDigest":selected["evidenceRevisionDigest"]}])
    );
    for (cookie, workspace_id, member) in [
        (&outsider, &workspace, "outsider"),
        (&foreign, &other_workspace, "operator"),
    ] {
        assert_eq!(
            call(
                &app,
                &granted_path,
                cookie,
                Some(json!({"workspaceId":workspace_id,"memberId":member}))
            )
            .await,
            (StatusCode::NOT_FOUND, json!({"error":"not_found"}))
        );
    }
    assert_eq!(
        call(&app, &path, &operator, Some(link_body(&late))).await.0,
        StatusCode::CREATED
    );
    sqlx::query("UPDATE checks SET title='Changed' WHERE workspace_id=$1 AND id='selected'")
        .bind(&workspace)
        .execute(&pool)
        .await
        .unwrap();
    let changed = check_selection(&app, &operator, "selected").await;
    assert_ne!(
        changed["evidenceRevisionDigest"],
        selected["evidenceRevisionDigest"]
    );
    assert_eq!(
        call(&app, &path, &operator, Some(link_body(&changed)))
            .await
            .0,
        StatusCode::CREATED
    );
    assert_eq!(
        call(&app, STATEMENTS, &operator, Some(draft.clone())).await,
        (StatusCode::OK, saved.clone())
    );
    assert_eq!(
        call(
            &app,
            &granted_path,
            &reviewer,
            Some(reviewer_binding.clone())
        )
        .await,
        (StatusCode::OK, original)
    );
    let (status, other_revision) = call(
        &app,
        ENGAGEMENTS,
        &operator,
        Some(engagement("other-revision", vec![changed])),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{other_revision}");
    release(&app, &operator, &other_revision).await;
    let (status, scoped) = call(
        &app,
        &handoff(&other_revision),
        &reviewer,
        Some(reviewer_binding),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{scoped}");
    assert!(scoped.get("statementReceiptLinks").is_none());
    let after = send(
        &app,
        &export_statement,
        Some(&operator),
        Some(operator_binding),
    )
    .await;
    assert_eq!(after.status(), StatusCode::OK);
    assert_eq!(
        to_bytes(after.into_body(), 128 * 1024).await.unwrap(),
        before
    );
    assert!(
        !std::str::from_utf8(&before)
            .unwrap()
            .contains("evidenceRevisionDigest")
    );

    // More mapped receipts than the snapshot limit must reject the whole new statement.
    sqlx::query("INSERT INTO review_evidence_receipts (workspace_id,check_id,evidence_revision_digest,evidence)
        SELECT $1,'selected','sha256:' || lpad(to_hex(n),64,'0'),'{}'::jsonb FROM generate_series(1,1001) n")
        .bind(&workspace).execute(&pool).await.unwrap();
    sqlx::query("INSERT INTO control_evidence_links (workspace_id,control_id,control_revision,check_id,evidence_revision_digest,check_title,result,checked_at,linked_by_member_id)
        SELECT $1,$2,1,'selected','sha256:' || lpad(to_hex(n),64,'0'),'Fixture','passed',now(),'operator' FROM generate_series(1,1001) n")
        .bind(&workspace).bind(control.parse::<i64>().unwrap()).execute(&pool).await.unwrap();
    let mut large = draft;
    large["requestId"] = json!("too-large");
    assert_eq!(
        call(&app, STATEMENTS, &operator, Some(large)).await,
        (
            StatusCode::UNPROCESSABLE_ENTITY,
            json!({"error":"statement_too_many_receipt_links"})
        )
    );
    assert!(!sqlx::query_scalar::<_,bool>("SELECT EXISTS(SELECT 1 FROM program_applicability_statements WHERE workspace_id=$1 AND request_id='too-large')")
        .bind(&workspace).fetch_one(&pool).await.unwrap());
}
