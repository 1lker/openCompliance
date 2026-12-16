use super::*;
use axum::body::to_bytes;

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

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn signed_slack_actions_are_scoped_and_replay_safe() {
    let (state, w, id) = fixture().await;
    let s = Slack {
        team: "T1".into(),
        secret: access::random_token().unwrap(),
        users: HashMap::from([("U1".into(), "owner".into()), ("U2".into(), "other".into())]),
    };
    let config = Arc::new(Config {
        workspace: w.clone(),
        slack: Some(s),
        linear: None,
        asana: None,
    });
    let ts = Utc::now().timestamp();
    let send = async |user: &str, text: &str, tamper: bool| {
        let mut body = format!("team_id=T1&user_id={user}&command=%2Fcompliance&text={text}");
        let secret = &config.slack.as_ref().unwrap().secret;
        let tag = hmac::sign(
            &hmac::Key::new(hmac::HMAC_SHA256, secret.as_bytes()),
            format!("v0:{ts}:{body}").as_bytes(),
        );
        let sig = open_compliance_core::canonical_json::hex_lower(tag.as_ref());
        if tamper {
            body.push('x');
        }
        let mut h = HeaderMap::new();
        h.insert("x-slack-request-timestamp", ts.to_string().parse().unwrap());
        h.insert("x-slack-signature", format!("v0={sig}").parse().unwrap());
        let response = crate::task_sync::receive(
            State(state.clone()),
            Path("slack".into()),
            Some(Extension(config.clone())),
            h,
            Bytes::from(body),
        )
        .await;
        let status = response.status();
        (
            status,
            String::from_utf8(to_bytes(response.into_body(), 8192).await.unwrap().to_vec())
                .unwrap(),
        )
    };
    let command = format!("complete+{id}");
    assert_eq!(send("U1", &command, true).await.0, StatusCode::UNAUTHORIZED);
    assert!(send("U1", "due", false).await.1.contains("Follow up"));
    assert!(!send("U2", "due", false).await.1.contains("Follow up"));
    for user in ["unknown", "U2"] {
        let (status, body) = send(user, &command, false).await;
        assert_eq!(status, StatusCode::OK, "{user}: {body}");
        assert!(body.contains("Sync conflict"), "{user}: {body}");
    }
    assert!(
        send("U1", &command, false)
            .await
            .1
            .contains("Task completed")
    );
    assert!(
        send("U1", &command, false)
            .await
            .1
            .contains("already received")
    );
    let counts=sqlx::query_as::<_,(i64,i64,i64)>("SELECT count(*) FILTER(WHERE kind='slack_conflict'),count(*) FILTER(WHERE kind='slack_completed' AND member_id='owner'),
        (SELECT count(*) FROM ad_hoc_tasks WHERE workspace_id=$1 AND previous_task_id=$2) FROM access_events WHERE workspace_id=$1")
        .bind(&w).bind(id).fetch_one(&state.pool).await.unwrap();
    assert_eq!(counts, (2, 1, 1));
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn tracker_cannot_reassign_as_contributor_or_close_without_review() {
    let (state, w, task) = fixture().await;
    let mut tx = state.pool.begin().await.unwrap();
    let owner = member(&mut tx, &w, "owner").await.unwrap();
    let other = member(&mut tx, &w, "other").await.unwrap();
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
        .bind(w).bind(id).fetch_one(&mut *tx).await.unwrap();
    assert_eq!(status, "action_completed");
}
