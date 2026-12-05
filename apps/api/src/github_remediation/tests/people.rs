use super::*;

/// A workspace with a failed run (1) and a later passing run (2) of one repository, two operators and
/// a second workspace that names the same members differently. Alice is named in both workspaces
/// (differently), Bob only in the other one.
struct Named {
    app: Router,
    workspace: String,
    failure: String,
    proof: String,
    codes: Vec<String>,
    _evidence_directory: tempfile::TempDir,
}

async fn named_workspaces() -> Named {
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
    let proof = fixture_check(
        &mut tx,
        &evidence_store,
        &workspace,
        "named",
        92,
        Some("2026-01-02T11:00:00Z"),
        "2026-01-02T12:00:00Z",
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
    fixture_run(
        &mut tx,
        &workspace,
        2,
        "2026-01-02T00:00:00Z",
        "2026-01-03T00:00:00Z",
        "passed",
        &proof,
    )
    .await;
    tx.commit().await.unwrap();
    let app = crate::app(
        AppState {
            pool,
            evidence_store: Some(evidence_store),
            access: AccessPolicy::new(ORIGIN, false, false).unwrap(),
            oidc: None,
            github: None,
        },
        Path::new("unused"),
    );
    Named {
        app,
        workspace,
        failure,
        proof,
        codes,
        _evidence_directory: evidence_directory,
    }
}

fn assign(named: &Named, actor: &str, owner: &str) -> Value {
    json!({
        "workspaceId": named.workspace, "memberId": actor, "requestId": "assign",
        "failureRunId": "1", "failureCheckId": named.failure, "ownerMemberId": owner,
    })
}

fn confirm(named: &Named, actor: &str) -> Value {
    json!({
        "workspaceId": named.workspace, "memberId": actor, "proofRunId": "2",
        "proofCheckId": named.proof,
    })
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for a disposable PostgreSQL DB"]
async fn task_owner_and_history_name_their_people_from_their_own_workspace() {
    let named = named_workspaces().await;
    let alice = sign_in(&named.app, &named.codes[0]).await;
    let (status, task) = call(
        &named.app,
        HISTORY,
        &alice,
        Some(assign(&named, "alice", "bob")),
    )
    .await;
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

    let (status, page) = call(&named.app, HISTORY, &alice, None).await;
    assert_eq!(status, StatusCode::OK, "{page}");
    assert_eq!(page["tasks"], json!([task]));
    for read in [&task, &page] {
        assert!(!read.to_string().contains("Foreign Alice"));
        assert!(!read.to_string().contains("Foreign Bob"));
    }
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for a disposable PostgreSQL DB"]
async fn verifier_is_named_from_their_own_workspace() {
    let named = named_workspaces().await;
    let bob = sign_in(&named.app, &named.codes[1]).await;
    let (status, task) = call(
        &named.app,
        HISTORY,
        &bob,
        Some(assign(&named, "bob", "bob")),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{task}");
    assert!(task["proof"].is_null());

    // Bob has no name in this workspace; the other workspace calls him "Foreign Bob".
    let bob_without_name = json!({"id":"bob","displayName":"","active":true});
    let verify = format!("{HISTORY}/{}/verify", task["id"].as_str().unwrap());
    let (status, verified) = call(
        &named.app,
        &verify,
        &bob,
        Some(confirm(&named, "bob")),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{verified}");
    assert_eq!(verified["proof"]["verifiedBy"], "bob");
    assert_eq!(verified["proof"]["verifiedByPerson"], bob_without_name);
    assert_eq!(verified["history"][0]["kind"], "verified");
    assert_eq!(verified["history"][0]["actor"], bob_without_name);

    let (status, page) = call(&named.app, HISTORY, &bob, None).await;
    assert_eq!(status, StatusCode::OK, "{page}");
    assert_eq!(page["tasks"], json!([verified]));
    assert_eq!(
        page["tasks"][0]["proof"]["verifiedByPerson"],
        bob_without_name
    );
    for read in [&verified, &page] {
        assert!(!read.to_string().contains("Foreign Bob"));
        assert!(!read.to_string().contains("Foreign Alice"));
    }
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for a disposable PostgreSQL DB"]
async fn an_owner_who_left_and_rejoined_leaves_the_task_without_an_owner() {
    let named = named_workspaces().await;
    let alice = sign_in(&named.app, &named.codes[0]).await;
    let (status, task) = call(
        &named.app,
        HISTORY,
        &alice,
        Some(assign(&named, "alice", "bob")),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{task}");
    assert_eq!(task["ownerMemberId"], "bob");

    let binding = |request: &str| {
        json!({"workspaceId": named.workspace, "memberId": "alice", "requestId": request})
    };
    let (status, left) = call(
        &named.app,
        "/api/members/bob/deactivate",
        &alice,
        Some(binding("bob-leaves")),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{left}");
    let (status, page) = call(&named.app, HISTORY, &alice, None).await;
    assert_eq!(status, StatusCode::OK, "{page}");
    assert!(page["tasks"][0]["ownerMemberId"].is_null());
    assert!(page["tasks"][0]["owner"].is_null());
    assert_eq!(page["tasks"][0]["history"][0]["owner"]["id"], "bob");
    assert_eq!(page["tasks"][0]["history"][0]["owner"]["active"], false);

    // Bob joins again. The task still has no owner, yet its history now finds him in the workspace.
    let (status, rejoined) = call(
        &named.app,
        "/api/members",
        &alice,
        Some(json!({
            "workspaceId": named.workspace, "memberId": "alice", "requestId": "bob-returns",
            "newMemberId": "bob", "displayName": "Bob Kim", "role": "operator",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{rejoined}");
    let (status, page) = call(&named.app, HISTORY, &alice, None).await;
    assert_eq!(status, StatusCode::OK, "{page}");
    let task = &page["tasks"][0];
    assert!(task["ownerMemberId"].is_null());
    assert!(task["owner"].is_null());
    assert_eq!(task["history"][0]["owner"]["id"], "bob");
    assert_eq!(task["history"][0]["owner"]["active"], true);
}
