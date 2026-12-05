use super::*;

const AUDITOR: &str = "auditor";

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn disposition_follow_ups_and_responses_name_their_people_from_their_own_workspace() {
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
    sqlx::query("INSERT INTO workspaces (id) VALUES ($1), ($2)")
        .bind(&workspace)
        .bind(&foreign_workspace)
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO checks (workspace_id, id, title, description, repository, checked_at, status, rule)
         VALUES ($1, 'change-approval', 'Change approval', 'Synthetic review fixture',
                 'example/audit-test', '2026-01-01T00:00:00Z', 'passed', 'Approval before merge')",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();
    let mut cookies = Vec::new();
    for (code_workspace, member, role, check) in [
        (&workspace, AUDITOR, Role::Reviewer, Some("change-approval")),
        (&workspace, "operator", Role::Operator, None),
        (&foreign_workspace, "operator", Role::Operator, None),
    ] {
        let code = crate::members::codes::issue_code(&pool, code_workspace, member, role, check)
            .await
            .unwrap();
        cookies.push(sign_in(&app, code).await);
    }
    // The auditor is named in this workspace; the operator only in the other one.
    sqlx::query(
        "INSERT INTO workspace_member_profiles (workspace_id, member_id, display_name)
         VALUES ($1, $3, 'Marta Ruiz'), ($2, $3, 'Foreign Auditor'), ($2, 'operator', 'Foreign Operator')",
    )
    .bind(&workspace)
    .bind(&foreign_workspace)
    .bind(AUDITOR)
    .execute(&pool)
    .await
    .unwrap();
    let (auditor, operator) = (&cookies[0], &cookies[1]);

    let (_, initial) = call(&app, REVIEW, auditor, None).await;
    let revision = initial["evidenceRevisionDigest"].as_str().unwrap();
    let marta = json!({"id":AUDITOR,"displayName":"Marta Ruiz"});
    let marta_for_operator = json!({"id":AUDITOR,"displayName":"Marta Ruiz","active":true});
    let unnamed_operator = json!({"id":"operator","displayName":"","active":true});

    let accepted = action(
        &workspace,
        AUDITOR,
        revision,
        "accept",
        json!({"disposition":"accepted","rationale":"Reviewed final commit."}),
    );
    let (status, recorded) = call(&app, DISPOSITION, auditor, Some(accepted)).await;
    assert_eq!(status, StatusCode::OK, "{recorded}");
    assert_eq!(recorded["currentDisposition"]["reviewerMemberId"], AUDITOR);
    assert_eq!(recorded["currentDisposition"]["reviewer"], marta);
    assert_eq!(recorded["dispositionHistory"][0]["reviewer"], marta);

    let request = action(
        &workspace,
        AUDITOR,
        revision,
        "follow-up",
        json!({"prompt":"Provide the change ticket."}),
    );
    let (status, opened) = call(&app, FOLLOW_UPS, auditor, Some(request)).await;
    assert_eq!(status, StatusCode::CREATED, "{opened}");
    let id = opened["followUps"][0]["id"].as_str().unwrap();
    assert_eq!(opened["followUps"][0]["requestedBy"], marta);
    assert!(opened["followUps"][0]["resolvedBy"].is_null());

    let response = action(
        &workspace,
        "operator",
        revision,
        "response",
        json!({"note":"Change ticket supplied."}),
    );
    let (status, responded) = call(
        &app,
        &format!("{FOLLOW_UPS}/{id}/responses"),
        operator,
        Some(response),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{responded}");
    let note = &responded["followUps"][0]["responses"][0];
    assert_eq!(note["authorMemberId"], "operator");
    assert_eq!(note["author"], unnamed_operator);
    // An operator reads the membership status of every person; a reviewer never does.
    assert_eq!(responded["followUps"][0]["requestedBy"], marta_for_operator);
    assert_eq!(
        responded["currentDisposition"]["reviewer"],
        marta_for_operator
    );

    let resolution = action(
        &workspace,
        AUDITOR,
        revision,
        "resolve",
        json!({"resolutionNote":"Verified the change ticket."}),
    );
    let (status, resolved) = call(
        &app,
        &format!("{FOLLOW_UPS}/{id}/resolve"),
        auditor,
        Some(resolution),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{resolved}");
    let closed = &resolved["followUps"][0];
    assert_eq!(closed["resolvedByMemberId"], AUDITOR);
    assert_eq!(closed["resolvedBy"], marta);
    assert_eq!(closed["requestedBy"], marta);
    assert_eq!(
        closed["responses"][0]["author"],
        json!({"id":"operator","displayName":""})
    );

    let (status, as_auditor) = call(&app, REVIEW, auditor, None).await;
    assert_eq!(status, StatusCode::OK, "{as_auditor}");
    assert_eq!(as_auditor["followUps"][0]["resolvedBy"], marta);
    assert_eq!(as_auditor["dispositionHistory"][0]["reviewer"], marta);
    let (status, as_operator) = call(&app, REVIEW, operator, None).await;
    assert_eq!(status, StatusCode::OK, "{as_operator}");
    assert_eq!(
        as_operator["followUps"][0]["resolvedBy"],
        marta_for_operator
    );
    assert_eq!(
        as_operator["followUps"][0]["responses"][0]["author"],
        unnamed_operator
    );
    for read in [&as_auditor, &as_operator, &recorded, &resolved] {
        assert!(!read.to_string().contains("Foreign Auditor"));
        assert!(!read.to_string().contains("Foreign Operator"));
    }
}
