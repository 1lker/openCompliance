use super::*;

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn b75c_356_45b_retention_vs_0162_code_host_writers_no_deadlock() {
    let _job_guard = JOB_RUN_ONCE_GUARD.read().await;
    let pool = test_pool().await;
    let (_dir, _store, app) = build_signed_app(pool.clone());
    let workspace = access::random_token().unwrap();
    let operator = sign_in_as(&pool, &app, &workspace, "operator", Role::Operator, &[]).await;

    let (st, rule) = send_json(
        &app,
        Method::PUT,
        "/api/retention/rules/people_records",
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "retentionDays": 1,
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{rule}");

    let old_ts = "2025-01-01T00:00:00Z";

    // --- Sub-case 1: Azure DevOps PR.4 -> PR.5 canonical lock order ---
    // Seed reversed physical order: `key-z@ado.test` before `key-a@ado.test`.
    sqlx::query(
        "INSERT INTO azure_devops_identities (workspace_id, identity_key, last_seen_at)
         VALUES ($1, 'key-z@ado.test', $2::timestamptz), ($1, 'key-a@ado.test', $2::timestamptz)",
    )
    .bind(&workspace)
    .bind(old_ts)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO azure_devops_pr_authors
             (workspace_id, repository_id, pull_request_id, created_by_unique_name, updated_at)
         VALUES ($1, 'repo-a', 1, 'key-a@ado.test', $2::timestamptz)",
    )
    .bind(&workspace)
    .bind(old_ts)
    .execute(&pool)
    .await
    .unwrap();

    // 1A: `purge_org_data` locks PR.4 ('key-a' -> 'key-z') BEFORE PR.5 ('repo-a', 1).
    let mut tx_h = pool.begin().await.unwrap();
    let holder_pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *tx_h)
        .await
        .unwrap();
    sqlx::query(
        "SELECT 1 FROM azure_devops_identities
         WHERE workspace_id = $1 AND identity_key = 'key-a@ado.test' FOR UPDATE",
    )
    .bind(&workspace)
    .execute(&mut *tx_h)
    .await
    .unwrap();

    let w_pool = pool.clone();
    let w_ws = workspace.clone();
    let purge_ado_task = tokio::spawn(async move {
        let mut tx = w_pool.begin().await?;
        open_compliance_azure_devops::azure_devops::store::purge_org_data(&mut tx, &w_ws).await?;
        tx.commit().await
    });
    assert!(
        wait_for_pg_blocker(&pool, holder_pid, &purge_ado_task).await,
        "ADO purge_org_data must lock key-a@ado.test first in ascending COLLATE C order"
    );
    sqlx::query(
        "SELECT 1 FROM azure_devops_identities
         WHERE workspace_id = $1 AND identity_key = 'key-z@ado.test' FOR UPDATE",
    )
    .bind(&workspace)
    .execute(&mut *tx_h)
    .await
    .unwrap();
    sqlx::query(
        "SELECT 1 FROM azure_devops_pr_authors
         WHERE workspace_id = $1 AND repository_id = 'repo-a' AND pull_request_id = 1 FOR UPDATE",
    )
    .bind(&workspace)
    .execute(&mut *tx_h)
    .await
    .unwrap();
    tx_h.commit().await.unwrap();
    purge_ado_task.await.unwrap().unwrap();

    // 1B: `record_known_identities_for_test` given reversed `[z, a]` locks `'key-a'` before `'key-z'`.
    sqlx::query(
        "INSERT INTO azure_devops_identities (workspace_id, identity_key, last_seen_at)
         VALUES ($1, 'key-z@ado.test', $2::timestamptz), ($1, 'key-a@ado.test', $2::timestamptz)",
    )
    .bind(&workspace)
    .bind(old_ts)
    .execute(&pool)
    .await
    .unwrap();
    let mut tx_h = pool.begin().await.unwrap();
    let holder_pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *tx_h)
        .await
        .unwrap();
    sqlx::query(
        "SELECT 1 FROM azure_devops_identities
         WHERE workspace_id = $1 AND identity_key = 'key-a@ado.test' FOR UPDATE",
    )
    .bind(&workspace)
    .execute(&mut *tx_h)
    .await
    .unwrap();

    let w_pool = pool.clone();
    let w_ws = workspace.clone();
    let upsert_ado_task = tokio::spawn(async move {
        let mut tx = w_pool.begin().await?;
        open_compliance_azure_devops::azure_devops::store::record_known_identities_for_test(
            &mut tx,
            &w_ws,
            &[
                (None, Some("key-z@ado.test"), None),
                (None, Some("key-a@ado.test"), None),
            ],
        )
        .await?;
        tx.commit().await
    });
    assert!(
        wait_for_pg_blocker(&pool, holder_pid, &upsert_ado_task).await,
        "ADO record_known_identities must sort keys so key-a@ado.test is locked before key-z@ado.test"
    );
    sqlx::query(
        "SELECT 1 FROM azure_devops_identities
         WHERE workspace_id = $1 AND identity_key = 'key-z@ado.test' FOR UPDATE",
    )
    .bind(&workspace)
    .execute(&mut *tx_h)
    .await
    .unwrap();
    tx_h.commit().await.unwrap();
    upsert_ado_task.await.unwrap().unwrap();

    // Clean ADO rows before GitLab sub-case so `execute_retention_run_in_tx(PeopleRecords)` hits
    // GitLab PR.7 (2, 'zoe') first.
    sqlx::query("DELETE FROM azure_devops_identities WHERE workspace_id = $1")
        .bind(&workspace)
        .execute(&pool)
        .await
        .unwrap();

    // --- Sub-case 2: GitLab PR.7 -> PR.8 -> PR.9 numeric project_id order (2 < 10) ---
    sqlx::query(
        "INSERT INTO gitlab_connections
             (workspace_id, base_url, disconnected_at, connected_by_member_id)
         VALUES ($1, 'https://old.gitlab.example', statement_timestamp(), 'operator')",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();

    let seed_gitlab = |pool: PgPool, ws: String| async move {
        sqlx::query(
            "INSERT INTO gitlab_project_identities
                 (workspace_id, project_id, username_lower, gitlab_user_id, username, last_seen_at)
             VALUES ($1, 10, 'alice', 10, 'alice', $2::timestamptz),
                    ($1, 2, 'zoe', 2, 'zoe', $2::timestamptz)",
        )
        .bind(&ws)
        .bind(old_ts)
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO gitlab_observed_mrs
                 (workspace_id, project_id, merge_request_iid, author_user_id, author_username, updated_at)
             VALUES ($1, 10, 1, 10, 'alice', $2::timestamptz),
                    ($1, 2, 5, 2, 'zoe', $2::timestamptz)",
        )
        .bind(&ws)
        .bind(old_ts)
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO gitlab_retrospective_approvals
                 (workspace_id, project_id, merge_request_iid, approver_member_id,
                  approver_gitlab_username, approved_at, reason)
             VALUES ($1, 2, 5, 'operator', 'zoe', $2::timestamptz, 'Emergency hotfix')",
        )
        .bind(&ws)
        .bind(old_ts)
        .execute(&pool)
        .await
        .unwrap();
    };
    seed_gitlab(pool.clone(), workspace.clone()).await;

    // 2A: `execute_retention_run_in_tx(PeopleRecords)` locks PR.7 (2, 'zoe') BEFORE (10, 'alice'),
    // PR.8, and PR.9 (proving numeric `project_id` ordering via `CanonicalLockKey`).
    let mut tx_h = pool.begin().await.unwrap();
    let holder_pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *tx_h)
        .await
        .unwrap();
    sqlx::query(
        "SELECT 1 FROM gitlab_project_identities
         WHERE workspace_id = $1 AND project_id = 2 AND username_lower = 'zoe' FOR UPDATE",
    )
    .bind(&workspace)
    .execute(&mut *tx_h)
    .await
    .unwrap();

    let r_pool = pool.clone();
    let r_ws = workspace.clone();
    let ret_gl_task = tokio::spawn(async move {
        let mut tx = r_pool.begin().await.unwrap();
        let outcome = execute_retention_run_in_tx(
            &mut tx,
            ExecuteRunParams {
                workspace_id: &r_ws,
                actor_member_id: "operator",
                trigger: DeletionTrigger::Manual,
                evidence_class: Some(EvidenceRetentionClass::PeopleRecords),
                reason: Some("Cycle b GitLab canonical order check"),
                request_id: Some("b75c-45b-gl-ret"),
                request_digest: Some(&[4u8; 32]),
            },
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
        outcome
    });
    assert!(
        wait_for_pg_blocker(&pool, holder_pid, &ret_gl_task).await,
        "retention run must lock numeric project_id=2 before project_id=10, PR.8, and PR.9"
    );
    sqlx::query(
        "SELECT 1 FROM gitlab_project_identities
         WHERE workspace_id = $1 AND project_id = 10 AND username_lower = 'alice' FOR UPDATE",
    )
    .bind(&workspace)
    .execute(&mut *tx_h)
    .await
    .unwrap();
    sqlx::query(
        "SELECT 1 FROM gitlab_observed_mrs
         WHERE workspace_id = $1 AND project_id = 2 AND merge_request_iid = 5 FOR UPDATE",
    )
    .bind(&workspace)
    .execute(&mut *tx_h)
    .await
    .unwrap();
    sqlx::query(
        "SELECT 1 FROM gitlab_retrospective_approvals
         WHERE workspace_id = $1 AND project_id = 2 AND merge_request_iid = 5 FOR UPDATE",
    )
    .bind(&workspace)
    .execute(&mut *tx_h)
    .await
    .unwrap();
    tx_h.commit().await.unwrap();
    let ret_outcome = ret_gl_task.await.unwrap();
    assert_eq!(ret_outcome.deleted_count, 5);

    // 2B: `sync_observed_projects_for_test` given reversed `[project 10, project 2]` flushes
    // PR.7 (2, 'zoe') BEFORE PR.7 (10, 'alice') and BEFORE PR.8 (`gitlab_observed_mrs`).
    seed_gitlab(pool.clone(), workspace.clone()).await;
    let mut tx_h = pool.begin().await.unwrap();
    let holder_pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *tx_h)
        .await
        .unwrap();
    sqlx::query(
        "SELECT 1 FROM gitlab_project_identities
         WHERE workspace_id = $1 AND project_id = 2 AND username_lower = 'zoe' FOR UPDATE",
    )
    .bind(&workspace)
    .execute(&mut *tx_h)
    .await
    .unwrap();

    let w_pool = pool.clone();
    let w_ws = workspace.clone();
    let sync_gl_task = tokio::spawn(async move {
        let mut tx = w_pool.begin().await?;
        open_compliance_gitlab::gitlab::store::sync_observed_projects_for_test(
            &mut tx,
            &w_ws,
            &[(10, 10, "alice"), (2, 2, "zoe")],
            &[(10, 1, 10, "alice"), (2, 5, 2, "zoe")],
        )
        .await?;
        tx.commit().await
    });
    assert!(
        wait_for_pg_blocker(&pool, holder_pid, &sync_gl_task).await,
        "GitLab multi-project flush must sort PR.7 before PR.8 with project_id=2 before 10"
    );
    sqlx::query(
        "SELECT 1 FROM gitlab_project_identities
         WHERE workspace_id = $1 AND project_id = 10 AND username_lower = 'alice' FOR UPDATE",
    )
    .bind(&workspace)
    .execute(&mut *tx_h)
    .await
    .unwrap();
    sqlx::query(
        "SELECT 1 FROM gitlab_observed_mrs
         WHERE workspace_id = $1 AND project_id = 2 AND merge_request_iid = 5 FOR UPDATE",
    )
    .bind(&workspace)
    .execute(&mut *tx_h)
    .await
    .unwrap();
    tx_h.commit().await.unwrap();
    sync_gl_task.await.unwrap().unwrap();

    // 2C: `save_connection_for_test` disconnected target-switch purge locks PR.7 (2, 'zoe') BEFORE
    // PR.7 (10, 'alice'), PR.8, and PR.9.
    let mut tx_h = pool.begin().await.unwrap();
    let holder_pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *tx_h)
        .await
        .unwrap();
    sqlx::query(
        "SELECT 1 FROM gitlab_project_identities
         WHERE workspace_id = $1 AND project_id = 2 AND username_lower = 'zoe' FOR UPDATE",
    )
    .bind(&workspace)
    .execute(&mut *tx_h)
    .await
    .unwrap();

    let w_pool = pool.clone();
    let w_ws = workspace.clone();
    let switch_gl_task = tokio::spawn(async move {
        let mut tx = w_pool.begin().await?;
        let member = access::Member {
            workspace_id: w_ws,
            member_id: "operator".to_owned(),
            role: Role::Operator,
            presets: Vec::new(),
        };
        let saved = open_compliance_gitlab::gitlab::store::save_connection_for_test(
            &mut tx,
            &member,
            "https://new.gitlab.example",
            b"sealed-token",
        )
        .await?;
        tx.commit().await?;
        Ok::<bool, sqlx::Error>(saved)
    });
    assert!(
        wait_for_pg_blocker(&pool, holder_pid, &switch_gl_task).await,
        "GitLab target-switch purge must lock PR.7 (2, 'zoe') first"
    );
    sqlx::query(
        "SELECT 1 FROM gitlab_project_identities
         WHERE workspace_id = $1 AND project_id = 10 AND username_lower = 'alice' FOR UPDATE",
    )
    .bind(&workspace)
    .execute(&mut *tx_h)
    .await
    .unwrap();
    sqlx::query(
        "SELECT 1 FROM gitlab_observed_mrs
         WHERE workspace_id = $1 AND project_id = 2 AND merge_request_iid = 5 FOR UPDATE",
    )
    .bind(&workspace)
    .execute(&mut *tx_h)
    .await
    .unwrap();
    sqlx::query(
        "SELECT 1 FROM gitlab_retrospective_approvals
         WHERE workspace_id = $1 AND project_id = 2 AND merge_request_iid = 5 FOR UPDATE",
    )
    .bind(&workspace)
    .execute(&mut *tx_h)
    .await
    .unwrap();
    tx_h.commit().await.unwrap();
    assert!(switch_gl_task.await.unwrap().unwrap());

    // --- Sub-case 3: Bitbucket PR.6 stale-delete pre-lock + L3(S, PR) -> L4(PR.6) + purge ---
    sqlx::query(
        "INSERT INTO bitbucket_workspace_identities
             (workspace_id, user_uuid, account_id, display_name, last_seen_at)
         VALUES ($1, '{zzzz-2}', 'acc-z', 'Zoe', $2::timestamptz),
                ($1, '{aaaa-1}', 'acc-a', 'Alice', $2::timestamptz)",
    )
    .bind(&workspace)
    .bind(old_ts)
    .execute(&pool)
    .await
    .unwrap();

    // 3A: `sync_workspace_identities_for_test` keeping `{zzzz-2}` and pruning stale `{aaaa-1}`
    // pre-locks existing rows in ascending `user_uuid COLLATE "C"` order (`{aaaa-1}` BEFORE `{zzzz-2}`).
    let mut tx_h = pool.begin().await.unwrap();
    let holder_pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *tx_h)
        .await
        .unwrap();
    sqlx::query(
        "SELECT 1 FROM bitbucket_workspace_identities
         WHERE workspace_id = $1 AND user_uuid = '{aaaa-1}' FOR UPDATE",
    )
    .bind(&workspace)
    .execute(&mut *tx_h)
    .await
    .unwrap();

    let w_pool = pool.clone();
    let w_ws = workspace.clone();
    let sync_bb_task = tokio::spawn(async move {
        let mut tx = w_pool.begin().await?;
        open_compliance_bitbucket::bitbucket::test_support::sync_workspace_identities_for_test(
            &mut tx,
            &w_ws,
            &[(
                "{zzzz-2}".to_owned(),
                Some("acc-z".to_owned()),
                Some("Zoe".to_owned()),
            )],
            true,
        )
        .await?;
        tx.commit().await
    });
    assert!(
        wait_for_pg_blocker(&pool, holder_pid, &sync_bb_task).await,
        "Bitbucket sync must pre-lock stale {{aaaa-1}} before upserting kept {{zzzz-2}}"
    );
    sqlx::query(
        "SELECT 1 FROM bitbucket_workspace_identities
         WHERE workspace_id = $1 AND user_uuid = '{zzzz-2}' FOR UPDATE",
    )
    .bind(&workspace)
    .execute(&mut *tx_h)
    .await
    .unwrap();
    tx_h.commit().await.unwrap();
    sync_bb_task.await.unwrap().unwrap();

    let remaining_bb: Vec<String> = sqlx::query_scalar(
        "SELECT user_uuid FROM bitbucket_workspace_identities
         WHERE workspace_id = $1 ORDER BY user_uuid COLLATE \"C\" ASC",
    )
    .bind(&workspace)
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(remaining_bb, vec!["{zzzz-2}".to_owned()]);

    // 3B: `sync_workspace_identities_for_test` takes `L3(S, PR)` BEFORE pre-locking PR.6 rows so
    // it cannot invert against `rules::update_rule(PeopleRecords)` (`L3(X, PR) -> L4(PR.6)`).
    sqlx::query(
        "INSERT INTO bitbucket_workspace_identities
             (workspace_id, user_uuid, account_id, display_name, last_seen_at)
         VALUES ($1, '{aaaa-1}', 'acc-a', 'Alice', $2::timestamptz)",
    )
    .bind(&workspace)
    .bind(old_ts)
    .execute(&pool)
    .await
    .unwrap();

    let mut tx_r = pool.begin().await.unwrap();
    let holder_pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *tx_r)
        .await
        .unwrap();
    sqlx::query(
        "SELECT pg_advisory_xact_lock(
             hashtextextended('evidence-retention-rule:' || $1 || ':people_records', 0)
         )",
    )
    .bind(&workspace)
    .execute(&mut *tx_r)
    .await
    .unwrap();

    let w_pool = pool.clone();
    let w_ws = workspace.clone();
    let sync_bb_l3_task = tokio::spawn(async move {
        let mut tx = w_pool.begin().await?;
        open_compliance_bitbucket::bitbucket::test_support::sync_workspace_identities_for_test(
            &mut tx,
            &w_ws,
            &[(
                "{zzzz-2}".to_owned(),
                Some("acc-z".to_owned()),
                Some("Zoe".to_owned()),
            )],
            true,
        )
        .await?;
        tx.commit().await
    });
    assert!(
        wait_for_pg_blocker(&pool, holder_pid, &sync_bb_l3_task).await,
        "Bitbucket sync must wait on L3(S, people_records) before taking FOR UPDATE on PR.6"
    );
    sqlx::query(
        "SELECT 1 FROM bitbucket_workspace_identities
         WHERE workspace_id = $1
         ORDER BY user_uuid COLLATE \"C\" ASC
         FOR NO KEY UPDATE",
    )
    .bind(&workspace)
    .execute(&mut *tx_r)
    .await
    .unwrap();
    tx_r.commit().await.unwrap();
    sync_bb_l3_task.await.unwrap().unwrap();

    // 3C: `purge_target_data_for_test` locks `{aaaa-1}` BEFORE `{zzzz-2}` in ascending COLLATE C order.
    sqlx::query(
        "INSERT INTO bitbucket_workspace_identities
             (workspace_id, user_uuid, account_id, display_name, last_seen_at)
         VALUES ($1, '{aaaa-1}', 'acc-a', 'Alice', $2::timestamptz)",
    )
    .bind(&workspace)
    .bind(old_ts)
    .execute(&pool)
    .await
    .unwrap();

    let mut tx_h = pool.begin().await.unwrap();
    let holder_pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *tx_h)
        .await
        .unwrap();
    sqlx::query(
        "SELECT 1 FROM bitbucket_workspace_identities
         WHERE workspace_id = $1 AND user_uuid = '{aaaa-1}' FOR UPDATE",
    )
    .bind(&workspace)
    .execute(&mut *tx_h)
    .await
    .unwrap();

    let w_pool = pool.clone();
    let w_ws = workspace.clone();
    let purge_bb_task = tokio::spawn(async move {
        let mut tx = w_pool.begin().await?;
        open_compliance_bitbucket::bitbucket::test_support::purge_target_data_for_test(
            &mut tx, &w_ws,
        )
        .await?;
        tx.commit().await
    });
    assert!(
        wait_for_pg_blocker(&pool, holder_pid, &purge_bb_task).await,
        "Bitbucket purge_target_data must lock {{aaaa-1}} before {{zzzz-2}}"
    );
    sqlx::query(
        "SELECT 1 FROM bitbucket_workspace_identities
         WHERE workspace_id = $1 AND user_uuid = '{zzzz-2}' FOR UPDATE",
    )
    .bind(&workspace)
    .execute(&mut *tx_h)
    .await
    .unwrap();
    tx_h.commit().await.unwrap();
    purge_bb_task.await.unwrap().unwrap();

    let bb_after_purge: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM bitbucket_workspace_identities WHERE workspace_id = $1",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(bb_after_purge, 0);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn b75c_356_45_github_window_store_record_canonical_lock_order_no_deadlock() {
    use std::num::NonZeroU64;

    let _job_guard = JOB_RUN_ONCE_GUARD.read().await;
    let pool = test_pool().await;
    let (_dir, store, app) = build_signed_app(pool.clone());
    let workspace = access::random_token().unwrap();
    let _operator = sign_in_as(&pool, &app, &workspace, "operator", Role::Operator, &[]).await;

    let installation_id = NonZeroU64::new(77).unwrap();
    let repo_id = NonZeroU64::new(901).unwrap();
    let repo = crate::github_transport::Repository {
        owner: "acme",
        name: "lock-order-repo",
    };
    let pr_a = NonZeroU64::new(101).unwrap();
    let pr_b = NonZeroU64::new(102).unwrap();

    // Pre-insert both captures so both rows already exist in `checks` and take `FOR SHARE` on
    // re-capture inside `github_window_store::record`.
    let mut seed_tx = pool.begin().await.unwrap();
    let cap_a = crate::github_store::store_capture(
        &mut seed_tx,
        Some(&store),
        &workspace,
        &repo,
        pr_a,
        deterministic_github_capture(),
    )
    .await
    .unwrap();
    let cap_b = crate::github_store::store_capture(
        &mut seed_tx,
        Some(&store),
        &workspace,
        &repo,
        pr_b,
        deterministic_github_capture(),
    )
    .await
    .unwrap();
    seed_tx.commit().await.unwrap();

    // Order the input captures in REVERSE `COLLATE "C"` `check_id` order (`id_high` before
    // `id_low`) so unsorted capture writes would lock `id_high` first and deadlock against a
    // `retest`-order locker holding `id_low` and requesting `id_high`.
    let ((pr_low, id_low), (pr_high, id_high)) = if cap_a.check_id < cap_b.check_id {
        ((pr_a, cap_a.check_id), (pr_b, cap_b.check_id))
    } else {
        ((pr_b, cap_b.check_id), (pr_a, cap_a.check_id))
    };
    assert!(id_low < id_high);

    // --- Sub-case 1: `retest`-order lock (`id_low` then `id_high`) vs reversed window record ---
    let mut tx_retest = pool.begin().await.unwrap();
    let pid_retest: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *tx_retest)
        .await
        .unwrap();
    sqlx::query("SELECT id FROM checks WHERE workspace_id = $1 AND id = $2 FOR UPDATE")
        .bind(&workspace)
        .bind(&id_low)
        .fetch_one(&mut *tx_retest)
        .await
        .unwrap();

    let t0 = DateTime::from_timestamp(1_764_000_000, 0).unwrap();
    let t1 = DateTime::from_timestamp(1_764_003_600, 0).unwrap();
    let t2 = DateTime::from_timestamp(1_764_007_200, 0).unwrap();

    let win_pool = pool.clone();
    let win_store = store.clone();
    let win_ws = workspace.clone();
    let win_task = tokio::spawn(async move {
        let mut tx = win_pool.begin().await.unwrap();
        let outcome = crate::github_window_store::record(
            &mut tx,
            Some(&win_store),
            &win_ws,
            installation_id,
            &crate::github_transport::Repository {
                owner: "acme",
                name: "lock-order-repo",
            },
            t0..t1,
            crate::github_transport::WindowCaptures {
                repository_id: repo_id,
                captures: vec![
                    (pr_high, deterministic_github_capture()),
                    (pr_low, deterministic_github_capture()),
                ],
                failure: None,
                fits_before: None,
            },
        )
        .await
        .expect("github_window_store::record must not deadlock against retest lock order");
        tx.commit().await.unwrap();
        outcome
    });

    assert!(
        wait_for_pg_blocker(&pool, pid_retest, &win_task).await,
        "github_window_store::record must pre-lock id_low before id_high in COLLATE \"C\" order"
    );

    // Request `id_high` while `win_task` waits on `id_low`. Without canonical pre-locking,
    // `win_task` already holds `id_high FOR SHARE` and PostgreSQL immediately raises 40P01!
    let locked_high: String =
        sqlx::query_scalar("SELECT id FROM checks WHERE workspace_id = $1 AND id = $2 FOR UPDATE")
            .bind(&workspace)
            .bind(&id_high)
            .fetch_one(&mut *tx_retest)
            .await
            .expect("canonical CR.0 pre-lock must prevent 40P01 with github_window_store::record");
    assert_eq!(locked_high, id_high);
    tx_retest.commit().await.unwrap();

    let outcome = win_task.await.unwrap();
    assert!(outcome.complete);
    // Original PR-number input order must be preserved in `outcome.check_ids` and the DB row.
    assert_eq!(outcome.check_ids, vec![id_high.clone(), id_low.clone()]);
    let persisted_ids: Vec<String> = sqlx::query_scalar(
        "SELECT check_ids FROM github_collection_runs
         WHERE workspace_id = $1 ORDER BY id DESC LIMIT 1",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(persisted_ids, vec![id_high.clone(), id_low.clone()]);

    // --- Sub-case 2: retention L2(X, connector_receipts) blocks github_window_store::record ---
    let mut tx_ret = pool.begin().await.unwrap();
    let pid_ret: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *tx_ret)
        .await
        .unwrap();
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1, 0))")
        .bind(format!(
            "evidence-retention-lifecycle:{workspace}:connector_receipts"
        ))
        .execute(&mut *tx_ret)
        .await
        .unwrap();

    let win_pool2 = pool.clone();
    let win_store2 = store.clone();
    let win_ws2 = workspace.clone();
    let win_task2 = tokio::spawn(async move {
        let mut tx = win_pool2.begin().await.unwrap();
        let outcome = crate::github_window_store::record(
            &mut tx,
            Some(&win_store2),
            &win_ws2,
            installation_id,
            &crate::github_transport::Repository {
                owner: "acme",
                name: "lock-order-repo",
            },
            t1..t2,
            crate::github_transport::WindowCaptures {
                repository_id: repo_id,
                captures: vec![
                    (pr_high, deterministic_github_capture()),
                    (pr_low, deterministic_github_capture()),
                ],
                failure: None,
                fits_before: None,
            },
        )
        .await
        .expect("github_window_store::record must complete once retention releases L2(X, CR)");
        tx.commit().await.unwrap();
        outcome
    });

    assert!(
        wait_for_pg_blocker(&pool, pid_ret, &win_task2).await,
        "github_window_store::record must acquire L2(S, CR) before locking checks"
    );
    tx_ret.commit().await.unwrap();

    let outcome2 = win_task2.await.unwrap();
    assert!(outcome2.complete);
    assert_eq!(outcome2.check_ids, vec![id_high, id_low]);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL"]
async fn b75d_356_61_github_remediation_checks_before_remediation_tasks_no_deadlock() {
    use std::num::NonZeroU64;

    let _job_guard = JOB_RUN_ONCE_GUARD.read().await;
    let pool = test_pool().await;
    let (_dir, store, app) = build_signed_app(pool.clone());
    let workspace = access::random_token().unwrap();
    let operator = sign_in_as(&pool, &app, &workspace, "operator", Role::Operator, &[]).await;
    let approver = sign_in_as(&pool, &app, &workspace, "approver", Role::Operator, &[]).await;

    let mut seed_tx = pool.begin().await.unwrap();
    crate::github_schedule_store::configure(
        &mut seed_tx,
        &workspace,
        Some(crate::github_schedule_store::Scope {
            installation_id: NonZeroU64::new(2).unwrap(),
            repository_id: NonZeroU64::new(51).unwrap(),
        }),
        24,
        true,
    )
    .await
    .unwrap();

    let head = "abcdef0123abcdef0123abcdef0123abcdef0123";
    let failed_snapshot = serde_json::from_value(json!({
        "authorId": 1,
        "mergedAt": "2026-01-01T12:00:00Z",
        "headSha": head,
        "reviewsComplete": true,
        "dismissalHistoryComplete": true,
        "reviews": [],
        "dismissals": [],
    }))
    .unwrap();
    let failed_capture = crate::github_store::store_capture(
        &mut seed_tx,
        Some(&store),
        &workspace,
        &crate::github_transport::Repository {
            owner: "example",
            name: "b75d-61-repo",
        },
        NonZeroU64::new(20).unwrap(),
        crate::github_transport::Capture {
            repository_id: NonZeroU64::new(51),
            snapshot: failed_snapshot,
            review_failure: None,
            dismissal_failure: None,
        },
    )
    .await
    .unwrap();
    assert_eq!(
        failed_capture.outcome,
        crate::github_approval::Outcome::Failed
    );
    let failed_check_id = failed_capture.check_id;

    let passed_snapshot = serde_json::from_value(json!({
        "authorId": 1,
        "mergedAt": "2026-01-02T12:00:00Z",
        "headSha": head,
        "reviewsComplete": true,
        "dismissalHistoryComplete": true,
        "reviews": [{
            "state": "approved",
            "id": 31,
            "reviewerId": 2,
            "commitSha": head,
            "submittedAt": "2026-01-02T11:00:00Z",
        }],
        "dismissals": [],
    }))
    .unwrap();
    let passed_capture = crate::github_store::store_capture(
        &mut seed_tx,
        Some(&store),
        &workspace,
        &crate::github_transport::Repository {
            owner: "example",
            name: "b75d-61-repo",
        },
        NonZeroU64::new(21).unwrap(),
        crate::github_transport::Capture {
            repository_id: NonZeroU64::new(51),
            snapshot: passed_snapshot,
            review_failure: None,
            dismissal_failure: None,
        },
    )
    .await
    .unwrap();
    assert_eq!(
        passed_capture.outcome,
        crate::github_approval::Outcome::Passed
    );
    let passed_check_id = passed_capture.check_id;

    for (run_id, lower, upper, outcome, check_id) in [
        (
            1_i64,
            "2026-01-01T00:00:00Z",
            "2026-01-02T00:00:00Z",
            "failed",
            failed_check_id.as_str(),
        ),
        (
            2_i64,
            "2026-01-02T00:00:00Z",
            "2026-01-03T00:00:00Z",
            "passed",
            passed_check_id.as_str(),
        ),
    ] {
        sqlx::query(
            "INSERT INTO github_scheduled_check_runs
                 (workspace_id, id, installation_id, repository_id, due_at, window_from,
                  recorded_at, rule_version, outcome, complete)
             VALUES ($1, $2, 2, 51, $4::text::timestamptz, $3::text::timestamptz,
                     $4::text::timestamptz + interval '1 minute', $5,
                     $6::text::check_status, true)",
        )
        .bind(&workspace)
        .bind(run_id)
        .bind(lower)
        .bind(upper)
        .bind(crate::github_approval::RULE_VERSION)
        .bind(outcome)
        .execute(&mut *seed_tx)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO github_scheduled_check_run_checks (workspace_id, run_id, check_id)
             VALUES ($1, $2, $3)",
        )
        .bind(&workspace)
        .bind(run_id)
        .bind(check_id)
        .execute(&mut *seed_tx)
        .await
        .unwrap();
    }
    seed_tx.commit().await.unwrap();

    let failed_digest = fetch_check_revision_digest(&app, &operator, &failed_check_id).await;
    let (st, proposed) = send_json(
        &app,
        Method::POST,
        &format!("/api/checks/{failed_check_id}/exceptions"),
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "b75d-61-propose",
            "ownerMemberId": "operator",
            "evidenceRevisionDigest": failed_digest,
            "reasonCode": "RESIDUAL_RISK_WITHIN_APPETITE",
            "reason": "Time-limited exception pending verified retest.",
            "expiresAt": (Utc::now() + chrono::Duration::days(1)).to_rfc3339(),
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{proposed}");
    let exception_id = proposed["exception"]["id"].as_str().unwrap().to_owned();

    let (st, approved) = send_json(
        &app,
        Method::POST,
        &format!("/api/checks/{failed_check_id}/exceptions/{exception_id}/decision"),
        &approver,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "approver",
            "requestId": "b75d-61-approve",
            "evidenceRevisionDigest": failed_digest,
            "decision": "approved",
            "reason": "Approved for remediation tracking.",
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{approved}");

    let (st, assigned) = send_json(
        &app,
        Method::POST,
        "/api/remediations/github",
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "b75d-61-assign-open",
            "ownerMemberId": "operator",
            "failureRunId": "1",
            "failureCheckId": failed_check_id,
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{assigned}");
    let task_id = assigned["id"].as_str().unwrap().to_owned();
    let task_id_num: i64 = task_id.parse().unwrap();

    // --- Phase 1: `verify` pre-locks `CR.0 checks` before `CR.2 github_remediations` ---
    let mut tx_v = pool.begin().await.unwrap();
    let pid_v: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *tx_v)
        .await
        .unwrap();
    sqlx::query("SELECT id FROM checks WHERE workspace_id = $1 AND id = $2 FOR UPDATE")
        .bind(&workspace)
        .bind(&passed_check_id)
        .fetch_one(&mut *tx_v)
        .await
        .unwrap();

    let verify_app = app.clone();
    let verify_cookie = operator.clone();
    let verify_ws = workspace.clone();
    let verify_task_id = task_id.clone();
    let verify_proof_check = passed_check_id.clone();
    let verify_task = tokio::spawn(async move {
        send_json(
            &verify_app,
            Method::POST,
            &format!("/api/remediations/github/{verify_task_id}/verify"),
            &verify_cookie,
            Some(json!({
                "workspaceId": verify_ws,
                "memberId": "operator",
                "proofRunId": "2",
                "proofCheckId": verify_proof_check,
            })),
        )
        .await
    });

    assert!(
        wait_for_pg_blocker(&pool, pid_v, &verify_task).await,
        "verify must wait on checks(P) before locking github_remediations"
    );
    let locked_task: i32 = sqlx::query_scalar(
        "SELECT 1 FROM github_remediations
         WHERE workspace_id = $1 AND id = $2
         FOR UPDATE NOWAIT",
    )
    .bind(&workspace)
    .bind(task_id_num)
    .fetch_one(&mut *tx_v)
    .await
    .expect("verify must not hold github_remediations lock while waiting on checks");
    assert_eq!(locked_task, 1);
    tx_v.commit().await.unwrap();

    let (verify_st, verify_resp) = verify_task.await.unwrap();
    assert_eq!(verify_st, StatusCode::OK, "{verify_resp}");

    // --- Phase 2: concurrent `assign` vs `retest::link` on verified task `T` (two-gate) ---
    let mut tx_gate_f = pool.begin().await.unwrap();
    let pid_f: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *tx_gate_f)
        .await
        .unwrap();
    sqlx::query("SELECT id FROM checks WHERE workspace_id = $1 AND id = $2 FOR SHARE")
        .bind(&workspace)
        .bind(&failed_check_id)
        .fetch_one(&mut *tx_gate_f)
        .await
        .unwrap();

    let mut tx_gate_t = pool.begin().await.unwrap();
    let pid_t: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *tx_gate_t)
        .await
        .unwrap();
    sqlx::query("SELECT id FROM remediation_tasks WHERE workspace_id = $1 AND id = $2 FOR SHARE")
        .bind(&workspace)
        .bind(task_id_num)
        .fetch_one(&mut *tx_gate_t)
        .await
        .unwrap();

    let assign_app = app.clone();
    let assign_cookie = operator.clone();
    let assign_ws = workspace.clone();
    let assign_failed = failed_check_id.clone();
    let assign_task = tokio::spawn(async move {
        send_json(
            &assign_app,
            Method::POST,
            "/api/remediations/github",
            &assign_cookie,
            Some(json!({
                "workspaceId": assign_ws,
                "memberId": "operator",
                "requestId": "b75d-61-assign-verified",
                "ownerMemberId": "operator",
                "failureRunId": "1",
                "failureCheckId": assign_failed,
            })),
        )
        .await
    });
    assert!(
        wait_for_pg_blocker(&pool, pid_t, &assign_task).await,
        "assign must acquire checks(F) FOR SHARE and wait on remediation_tasks(T) FOR SHARE"
    );

    let retest_task = tokio::spawn(async move {
        send_json(
            &app,
            Method::POST,
            &format!("/api/checks/{failed_check_id}/exceptions/{exception_id}/retest"),
            &operator,
            Some(json!({
                "workspaceId": workspace,
                "memberId": "operator",
                "requestId": "b75d-61-retest-link",
                "evidenceRevisionDigest": failed_digest,
                "remediationId": task_id,
            })),
        )
        .await
    });
    assert!(
        wait_for_pg_blocker(&pool, pid_f, &retest_task).await,
        "retest::link must wait on checks(F) FOR SHARE before locking remediation_tasks(T)"
    );

    tx_gate_t.commit().await.unwrap();
    tx_gate_f.commit().await.unwrap();

    let (assign_res, retest_res) = tokio::join!(assign_task, retest_task);
    let (assign_st, assign_resp) = assign_res.unwrap();
    let (retest_st, retest_resp) = retest_res.unwrap();
    assert_eq!(assign_st, StatusCode::OK, "{assign_resp}");
    assert_eq!(retest_st, StatusCode::CREATED, "{retest_resp}");
}
