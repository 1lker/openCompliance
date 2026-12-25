use super::*;

async fn fixture() -> (AppState, String, i64) {
    let pool = crate::test_support::connect_and_migrate_env(
        "OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL",
    )
    .await;
    let w = access::random_token().unwrap();
    sqlx::query("INSERT INTO workspaces(id) VALUES($1)")
        .bind(&w)
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("INSERT INTO workspace_members(workspace_id,member_id,role,presets)
        SELECT $1,who,'operator',ARRAY['contributor']::member_preset[] FROM unnest(ARRAY['owner','other']) who")
        .bind(&w).execute(&pool).await.unwrap();
    let task=sqlx::query_scalar("INSERT INTO ad_hoc_tasks(workspace_id,title,owner_member_id,due_on,repeat,created_by,request_id)
        VALUES($1,'Follow up','owner',current_date,'weekly','owner','seed') RETURNING id")
        .bind(&w).fetch_one(&pool).await.unwrap();
    (
        AppState {
            pool,
            access: access::AccessPolicy::new("http://127.0.0.1:3000", false, false).unwrap(),
            oidc: None,
            github: None,
            evidence_store: None,
        },
        w,
        task,
    )
}

pub(crate) async fn tracker_cannot_reassign_as_contributor_or_close_without_review() {
    let (state, w, task) = fixture().await;
    let mut tx = state.pool.begin().await.unwrap();
    let owner = mapped_member(&mut tx, &w, "owner", &[]).await.unwrap();
    let other = mapped_member(&mut tx, &w, "other", &[]).await.unwrap();
    let l = Link {
        kind: "task".into(),
        id: task,
        remote: "remote".into(),
    };
    let local = l.local(&mut tx, &w).await.unwrap();
    let mut target = local.clone();
    target.owner = "other".into();
    assert!(
        l.apply(&mut tx, &owner, &local, &target, "assign")
            .await
            .is_err()
    );
    assert_eq!(l.local(&mut tx, &w).await.unwrap(), local);
    let id=sqlx::query_scalar::<_,i64>("INSERT INTO nonconformities(workspace_id,source_kind,discovered_on,created_by_member_id,request_id,request_digest)
        VALUES($1,'incident',current_date,'owner','seed',$2) RETURNING id").bind(&w).bind([0u8;32].as_slice()).fetch_one(&mut *tx).await.unwrap();
    sqlx::query("INSERT INTO nonconformity_revisions(workspace_id,nonconformity_id,revision,title,description,severity,owner_member_id,due_on,status,revised_by_member_id,request_id,request_digest)
        VALUES($1,$2,1,'Issue','Resolve issue','high','owner',current_date+30,'open','owner','seed',$3)")
        .bind(&w).bind(id).bind([0u8;32].as_slice()).execute(&mut *tx).await.unwrap();
    let action = Link {
        kind: "action".into(),
        id,
        remote: "remote".into(),
    };
    let mut done = local.clone();
    done.done = true;
    assert!(
        action
            .apply(&mut tx, &other, &local, &done, "refused")
            .await
            .is_err()
    );
    action
        .apply(&mut tx, &owner, &local, &done, "complete")
        .await
        .unwrap();
    let status=sqlx::query_scalar::<_,String>("SELECT status FROM nonconformity_revisions WHERE workspace_id=$1 AND nonconformity_id=$2 AND revision=2")
        .bind(&w).bind(id).fetch_one(&mut *tx).await.unwrap();
    assert_eq!(status, "action_completed");

    // A mapping saved by an administrator by custom role acts for a member only while the one who
    // saved it may manage that member, compared with what both hold now.
    sqlx::query(
        "WITH added AS (
            INSERT INTO workspace_custom_roles (workspace_id, name, grants)
            VALUES ($1, 'Operations',
                '[{\"capability\": \"workspace_administration\", \"reach\": \"workspace\"}]')
            RETURNING id
         )
         UPDATE workspace_members SET custom_role_id = (SELECT id FROM added)
         WHERE workspace_id = $1 AND member_id = 'other'",
    )
    .bind(&w)
    .execute(&mut *tx)
    .await
    .unwrap();
    let author = |member_id: Option<&str>, administrator| Author {
        member_id: member_id.map(str::to_owned),
        administrator,
    };
    let by_other = [author(Some("other"), false)];
    assert!(mapped_member(&mut tx, &w, "owner", &by_other).await.is_ok());
    // One who has left counts when they held the Administrator role, and an unknown one never.
    for (left, counts) in [
        (author(Some("departed"), true), true),
        (author(Some("departed"), false), false),
        (author(None, true), false),
    ] {
        let both = [by_other[0].clone(), left];
        assert_eq!(
            mapped_member(&mut tx, &w, "owner", &both).await.is_ok(),
            counts,
            "{both:?}"
        );
    }
    for change in [
        "UPDATE workspace_members SET presets = ARRAY['administrator']::member_preset[]
             WHERE workspace_id = $1 AND member_id = 'owner'",
        "UPDATE workspace_members SET custom_role_id = NULL,
                presets = CASE member_id WHEN 'owner' THEN ARRAY['contributor']::member_preset[]
                          ELSE presets END
             WHERE workspace_id = $1",
    ] {
        sqlx::query(change)
            .bind(&w)
            .execute(&mut *tx)
            .await
            .unwrap();
        assert!(
            mapped_member(&mut tx, &w, "owner", &by_other)
                .await
                .is_err()
        );
        assert!(mapped_member(&mut tx, &w, "owner", &[]).await.is_ok());
    }
}
