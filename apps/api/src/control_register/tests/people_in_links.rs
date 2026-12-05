use super::*;

const RISKS: &str = "/api/program/risks";
const PROGRAM_SCOPE: &str = "/api/program/scope";

async fn app_with_pool() -> (PgPool, Router) {
    let pool = PgPool::connect(
        &std::env::var("OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL").unwrap(),
    )
    .await
    .unwrap();
    open_compliance_migrations::MIGRATOR
        .run(&pool)
        .await
        .unwrap();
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
    (pool, app)
}

/// `operator` is named in `workspace`; `peer` has no name there but one in `foreign_workspace`,
/// where `operator` is also named differently.
async fn name_members(pool: &PgPool, workspace: &str, foreign_workspace: &str) {
    sqlx::query(
        "INSERT INTO workspace_member_profiles (workspace_id, member_id, display_name)
         VALUES ($1, 'operator', 'Priya Shah'), ($2, 'operator', 'Foreign Operator'),
                ($2, 'peer', 'Lena Fischer')",
    )
    .bind(workspace)
    .bind(foreign_workspace)
    .execute(pool)
    .await
    .unwrap();
}

fn control_definition(workspace: &str, request_id: &str, title: &str) -> Value {
    json!({"workspaceId":workspace,"memberId":"operator","requestId":request_id,
        "title":title,"objective":"Review changes before deployment.",
        "scope":"Production","ownerMemberId":"operator","applicability":"applicable",
        "nextReviewOn":"2027-03-01"})
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn treatment_control_links_name_who_linked_them_from_their_own_workspace() {
    let (pool, app) = app_with_pool().await;
    let workspace = access::random_token().unwrap();
    let foreign_workspace = access::random_token().unwrap();
    let operator = sign_in(&pool, &app, &workspace, "operator", Role::Operator).await;
    let peer = sign_in(&pool, &app, &workspace, "peer", Role::Operator).await;
    sign_in(&pool, &app, &foreign_workspace, "operator", Role::Operator).await;
    sign_in(&pool, &app, &foreign_workspace, "peer", Role::Operator).await;
    name_members(&pool, &workspace, &foreign_workspace).await;

    let mut control_ids = Vec::new();
    for (request_id, title) in [
        ("release-approval", "Release approval"),
        ("access-review", "Access review"),
    ] {
        let (status, created) = call(
            &app,
            CONTROLS,
            Some(&operator),
            Some(control_definition(&workspace, request_id, title)),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{created}");
        control_ids.push(created["control"]["id"].clone());
    }
    let risk = json!({"workspaceId":workspace,"memberId":"operator","requestId":"risk",
        "title":"Emergency change delays","riskStatement":"Urgent changes may bypass review.",
        "ownerMemberId":"operator"});
    let (status, created) = call(&app, RISKS, Some(&operator), Some(risk)).await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let path = format!(
        "{RISKS}/{}/treatment-controls",
        created["risk"]["id"].as_str().unwrap()
    );
    let pin = |member: &str, control: &Value| {
        json!({"workspaceId":workspace,"memberId":member,"expectedRiskRevision":1,
            "controlId":control,"controlRevision":1})
    };

    let (status, by_operator) = call(
        &app,
        &path,
        Some(&operator),
        Some(pin("operator", &control_ids[0])),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{by_operator}");
    assert_eq!(by_operator["link"]["linkedByMemberId"], "operator");
    assert_eq!(
        by_operator["link"]["linkedBy"],
        json!({"id":"operator","displayName":"Priya Shah","active":true})
    );
    let (status, by_peer) =
        call(&app, &path, Some(&peer), Some(pin("peer", &control_ids[1]))).await;
    assert_eq!(status, StatusCode::CREATED, "{by_peer}");
    assert_eq!(
        by_peer["link"]["linkedBy"],
        json!({"id":"peer","displayName":"","active":true})
    );

    let (status, listed) = call(&app, &path, Some(&operator), None).await;
    assert_eq!(status, StatusCode::OK, "{listed}");
    assert_eq!(
        listed["links"],
        json!([by_peer["link"], by_operator["link"]])
    );
    assert!(!listed.to_string().contains("Lena Fischer"));
    assert!(!listed.to_string().contains("Foreign Operator"));
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn scope_assignments_name_who_assigned_them_from_their_own_workspace() {
    let (pool, app) = app_with_pool().await;
    let workspace = access::random_token().unwrap();
    let foreign_workspace = access::random_token().unwrap();
    let operator = sign_in(&pool, &app, &workspace, "operator", Role::Operator).await;
    let peer = sign_in(&pool, &app, &workspace, "peer", Role::Operator).await;
    sign_in(&pool, &app, &foreign_workspace, "operator", Role::Operator).await;
    sign_in(&pool, &app, &foreign_workspace, "peer", Role::Operator).await;
    name_members(&pool, &workspace, &foreign_workspace).await;

    let mut entry_ids = Vec::new();
    for (request_id, name) in [("checkout", "Checkout"), ("billing", "Billing")] {
        let entry = json!({"workspaceId":workspace,"memberId":"operator","requestId":request_id,
            "kind":"system","name":name,"description":"Transaction logging and payment capture."});
        let (status, created) = call(&app, PROGRAM_SCOPE, Some(&operator), Some(entry)).await;
        assert_eq!(status, StatusCode::CREATED, "{created}");
        entry_ids.push(created["entry"]["id"].clone());
    }
    let (status, created) = call(
        &app,
        CONTROLS,
        Some(&operator),
        Some(control_definition(
            &workspace,
            "release-approval",
            "Release approval",
        )),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let path = format!(
        "{CONTROLS}/{}/scope-links",
        created["control"]["id"].as_str().unwrap()
    );
    let assign = |member: &str, entry: &Value| json!({"workspaceId":workspace,"memberId":member,"expectedRevision":1,"scopeEntryId":entry});

    let (status, by_operator) = call(
        &app,
        &path,
        Some(&operator),
        Some(assign("operator", &entry_ids[0])),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{by_operator}");
    assert_eq!(by_operator["link"]["linkedByMemberId"], "operator");
    assert_eq!(
        by_operator["link"]["linkedBy"],
        json!({"id":"operator","displayName":"Priya Shah","active":true})
    );
    let (status, by_peer) = call(
        &app,
        &path,
        Some(&peer),
        Some(assign("peer", &entry_ids[1])),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{by_peer}");
    assert_eq!(
        by_peer["link"]["linkedBy"],
        json!({"id":"peer","displayName":"","active":true})
    );

    let (status, listed) = call(&app, &path, Some(&operator), None).await;
    assert_eq!(status, StatusCode::OK, "{listed}");
    assert_eq!(
        listed["links"],
        json!([by_peer["link"], by_operator["link"]])
    );
    assert!(!listed.to_string().contains("Lena Fischer"));
    assert!(!listed.to_string().contains("Foreign Operator"));
}
