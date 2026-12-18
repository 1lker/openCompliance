use super::*;

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn a_retired_control_is_refused_as_a_new_compensating_control() {
    let pool = crate::test_support::connect_and_migrate_env(
        "OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL",
    )
    .await;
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
    let operator = login(&app, &pool, &workspace, "operator", Role::Operator, None).await;
    let first_check = failed_check(&pool, &workspace, 31, false).await;
    let first_digest = digest(&app, &operator, &first_check).await;
    let second_check = failed_check(&pool, &workspace, 32, false).await;
    let second_digest = digest(&app, &operator, &second_check).await;
    let control = json!({"workspaceId":workspace,"memberId":"operator","requestId":"retired-compensating",
        "title":"Release verification","objective":"Check releases.","scope":"Production",
        "ownerMemberId":"operator","applicability":"applicable","nextReviewOn":"2028-01-01"});
    let (status, created) = call(&app, "/api/controls", &operator, Some(control)).await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let control_id = created["control"]["id"].as_str().unwrap();
    let proposal = |check_digest: &str, request_id: &str| {
        json!({"workspaceId":workspace,"memberId":"operator","requestId":request_id,
            "evidenceRevisionDigest":check_digest,"ownerMemberId":"operator",
            "reasonCode":"RESIDUAL_RISK_WITHIN_APPETITE","reason":"Document response coverage.",
            "expiresAt":(Utc::now()+Duration::days(1)).to_rfc3339(),
            "compensatingControl":{"controlId":control_id,"controlRevision":1}})
    };
    let first_route = format!("/api/checks/{first_check}/exceptions");
    let first = proposal(&first_digest, "before-retirement");
    let (status, saved) = call(&app, &first_route, &operator, Some(first.clone())).await;
    assert_eq!(status, StatusCode::CREATED, "{saved}");

    let (status, retired) = call(
        &app,
        &format!("/api/controls/{control_id}/retire"),
        &operator,
        Some(
            json!({"workspaceId":workspace,"memberId":"operator","requestId":"retire-compensating",
            "reason":"Replaced."}),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{retired}");

    // The proposal recorded before the retirement still replays as it was.
    let (status, replayed) = call(&app, &first_route, &operator, Some(first)).await;
    assert_eq!(status, StatusCode::OK, "{replayed}");
    assert_eq!(
        replayed["exception"]["compensatingControl"],
        saved["exception"]["compensatingControl"]
    );
    // A new proposal may not name the retired control, and records nothing.
    assert_eq!(
        call(
            &app,
            &format!("/api/checks/{second_check}/exceptions"),
            &operator,
            Some(proposal(&second_digest, "after-retirement")),
        )
        .await,
        (StatusCode::CONFLICT, json!({"error":"control_retired"}))
    );
    let recorded: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM check_exception_proposals WHERE workspace_id=$1 AND check_id=$2",
    )
    .bind(&workspace)
    .bind(&second_check)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(recorded, 0);
}
