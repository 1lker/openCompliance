use super::*;

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for a disposable PostgreSQL DB"]
async fn task_owner_and_history_name_their_people_from_their_own_workspace() {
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
    let mut codes = Vec::new();
    for member in ["alice", "bob"] {
        codes.push(
            crate::members::codes::issue_code(&pool, &workspace, member, Role::Operator, None)
                .await
                .unwrap(),
        );
    }
    crate::members::codes::issue_code(&pool, &other_workspace, "erin", Role::Operator, None)
        .await
        .unwrap();
    // Alice is named here; Bob only in the other workspace.
    sqlx::query(
        "INSERT INTO workspace_member_profiles (workspace_id, member_id, display_name)
         VALUES ($1, 'alice', 'Priya Shah'), ($2, 'alice', 'Foreign Alice'), ($2, 'bob', 'Foreign Bob')",
    )
    .bind(&workspace)
    .bind(&other_workspace)
    .execute(&pool)
    .await
    .unwrap();
    let mut tx = pool.begin().await.unwrap();
    schedules::configure(
        &mut tx,
        &workspace,
        Some(Scope {
            installation_id: NonZeroU64::new(2).unwrap(),
            repository_id: NonZeroU64::new(51).unwrap(),
        }),
        24,
        true,
    )
    .await
    .unwrap();
    let evidence_directory = tempfile::tempdir().unwrap();
    fs::set_permissions(evidence_directory.path(), fs::Permissions::from_mode(0o700)).unwrap();
    let evidence_store = EvidenceStore::open(evidence_directory.path().to_owned()).unwrap();
    let failure = fixture_check(
        &mut tx,
        &evidence_store,
        &workspace,
        "named",
        91,
        None,
        "2026-01-01T12:00:00Z",
    )
    .await;
    fixture_run(
        &mut tx,
        &workspace,
        1,
        "2026-01-01T00:00:00Z",
        "2026-01-02T00:00:00Z",
        "failed",
        &failure,
    )
    .await;
    tx.commit().await.unwrap();
    let app = crate::app(
        AppState {
            pool: pool.clone(),
            evidence_store: Some(evidence_store),
            access: AccessPolicy::new(ORIGIN, false, false).unwrap(),
            oidc: None,
            github: None,
        },
        Path::new("unused"),
    );
    let alice = sign_in(&app, &codes[0]).await;
    let assign = json!({
        "workspaceId": workspace, "memberId": "alice", "requestId": "assign",
        "failureRunId": "1", "failureCheckId": failure, "ownerMemberId": "bob",
    });
    let (status, task) = call(&app, HISTORY, &alice, Some(assign)).await;
    assert_eq!(status, StatusCode::OK, "{task}");

    let alice_by_name = json!({"id":"alice","displayName":"Priya Shah","active":true});
    let bob_without_name = json!({"id":"bob","displayName":"","active":true});
    assert_eq!(task["ownerMemberId"], "bob");
    assert_eq!(task["owner"], bob_without_name);
    let entry = &task["history"][0];
    assert_eq!(entry["actorMemberId"], "alice");
    assert_eq!(entry["actor"], alice_by_name);
    assert_eq!(entry["ownerMemberId"], "bob");
    assert_eq!(entry["owner"], bob_without_name);

    let (status, page) = call(&app, HISTORY, &alice, None).await;
    assert_eq!(status, StatusCode::OK, "{page}");
    assert_eq!(page["tasks"], json!([task]));
    for read in [&task, &page] {
        assert!(!read.to_string().contains("Foreign Alice"));
        assert!(!read.to_string().contains("Foreign Bob"));
    }
}
