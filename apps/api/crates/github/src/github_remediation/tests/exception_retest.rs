use chrono::{Duration, Utc};

use super::*;

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for a disposable PostgreSQL DB"]
async fn verified_retest_pins_archived_failure_and_passing_proof_without_granting_access() {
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
    let operator_code =
        crate::members::codes::issue_code(&pool, &workspace, "operator", Role::Operator, None)
            .await
            .unwrap();
    let foreign_code = crate::members::codes::issue_code(
        &pool,
        &foreign_workspace,
        "foreign-operator",
        Role::Operator,
        None,
    )
    .await
    .unwrap();
    let evidence_directory = tempfile::tempdir().unwrap();
    fs::set_permissions(evidence_directory.path(), fs::Permissions::from_mode(0o700)).unwrap();
    let store = EvidenceStore::open(evidence_directory.path().to_owned()).unwrap();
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
    let failed = fixture_check(
        &mut tx,
        &store,
        &workspace,
        "example",
        20,
        None,
        "2026-01-01T12:00:00Z",
    )
    .await;
    let passed = fixture_check(
        &mut tx,
        &store,
        &workspace,
        "example",
        21,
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
        &failed,
    )
    .await;
    fixture_run(
        &mut tx,
        &workspace,
        2,
        "2026-01-02T00:00:00Z",
        "2026-01-03T00:00:00Z",
        "passed",
        &passed,
    )
    .await;
    tx.commit().await.unwrap();
    let reviewer_code = crate::members::codes::issue_code(
        &pool,
        &workspace,
        "reviewer",
        Role::Reviewer,
        Some(&failed),
    )
    .await
    .unwrap();
    let app = crate::app(
        AppState {
            pool: pool.clone(),
            evidence_store: Some(store),
            access: AccessPolicy::new(ORIGIN, false, false).unwrap(),
            oidc: None,
            github: None,
        },
        Path::new("unused"),
    );
    let operator = sign_in(&app, &operator_code).await;
    let foreign = sign_in(&app, &foreign_code).await;
    let reviewer = sign_in(&app, &reviewer_code).await;
    sqlx::query(
        "INSERT INTO workspace_member_profiles (workspace_id, member_id, display_name)
         VALUES ($1, 'operator', 'Priya Shah'), ($2, 'operator', 'Foreign Operator'),
                ($2, 'stranger', 'Lena Fischer')",
    )
    .bind(&workspace)
    .bind(&foreign_workspace)
    .execute(&pool)
    .await
    .unwrap();
    let failed_review = format!("/api/checks/{failed}/review");
    let passed_review = format!("/api/checks/{passed}/review");
    let (status, original) = call(&app, &failed_review, &operator, None).await;
    assert_eq!(status, StatusCode::OK, "{original}");
    let failed_digest = original["evidenceRevisionDigest"].as_str().unwrap();
    let route = format!("/api/checks/{failed}/exceptions");
    let read = format!("{route}?evidenceRevisionDigest={failed_digest}");
    let proposal = json!({"workspaceId":workspace,"memberId":"operator","requestId":"proposal","ownerMemberId":"operator",
        "evidenceRevisionDigest":failed_digest,"reason":"Document the time-limited exception.",
        "expiresAt":(Utc::now()+Duration::days(1)).to_rfc3339()});
    let (status, proposed) = call(&app, &route, &operator, Some(proposal)).await;
    assert_eq!(status, StatusCode::CREATED, "{proposed}");
    let exception_id = proposed["exception"]["id"].as_str().unwrap();
    let approval = json!({"workspaceId":workspace,"memberId":"reviewer","requestId":"approve","evidenceRevisionDigest":failed_digest,
        "decision":"approved","reason":"Accepted the temporary record."});
    let (status, approved) = call(
        &app,
        &format!("{route}/{exception_id}/decision"),
        &reviewer,
        Some(approval),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{approved}");
    assert!(approved["exception"].get("verifiedRetest").is_none());
    let owner = json!({"workspaceId":workspace,"memberId":"operator","requestId":"task","ownerMemberId":"operator",
        "failureRunId":"1","failureCheckId":failed});
    let (status, task) = call(&app, HISTORY, &operator, Some(owner)).await;
    assert_eq!(status, StatusCode::OK, "{task}");
    let task_id = task["id"].as_str().unwrap();
    let link = format!("{route}/{exception_id}/retest");
    let input = json!({"workspaceId":workspace,"memberId":"operator","requestId":"link-proof","evidenceRevisionDigest":failed_digest,
        "remediationId":task_id});
    assert_eq!(
        call(&app, &link, &operator, Some(input.clone())).await,
        (
            StatusCode::CONFLICT,
            json!({"error":"remediation_not_verified"})
        )
    );
    assert_eq!(
        call(&app, &link, &foreign, Some(input.clone())).await,
        (StatusCode::NOT_FOUND, json!({"error":"not_found"}))
    );
    let verify = json!({"workspaceId":workspace,"memberId":"operator","proofRunId":"2","proofCheckId":passed});
    let (status, verified) = call(
        &app,
        &format!("{HISTORY}/{task_id}/verify"),
        &operator,
        Some(verify),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{verified}");
    let mut unauthorized = input.clone();
    unauthorized["memberId"] = json!("reviewer");
    assert_eq!(
        call(&app, &link, &reviewer, Some(unauthorized)).await,
        (StatusCode::FORBIDDEN, json!({"error":"role_not_allowed"}))
    );
    sqlx::query(
        "UPDATE checks SET description='Later failure metadata' WHERE workspace_id=$1 AND id=$2",
    )
    .bind(&workspace)
    .bind(&failed)
    .execute(&pool)
    .await
    .unwrap();
    let (_, changed) = call(&app, &failed_review, &operator, None).await;
    assert_ne!(changed["evidenceRevisionDigest"], failed_digest);
    let (_, passing) = call(&app, &passed_review, &operator, None).await;
    let proof_digest = passing["evidenceRevisionDigest"].as_str().unwrap();
    let archives = (
        bundle(&app, &failed, &operator, &workspace).await,
        bundle(&app, &passed, &operator, &workspace).await,
    );

    let mut verifying = pool.begin().await.unwrap();
    let verifier_pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *verifying)
        .await
        .unwrap();
    sqlx::query("SELECT 1 FROM github_remediations WHERE workspace_id=$1 AND id=$2 FOR UPDATE")
        .bind(&workspace)
        .bind(task_id.parse::<i64>().unwrap())
        .fetch_one(&mut *verifying)
        .await
        .unwrap();
    let waiting = tokio::spawn({
        let (app, link, operator, input) =
            (app.clone(), link.clone(), operator.clone(), input.clone());
        async move { call(&app, &link, &operator, Some(input)).await }
    });
    tokio::time::timeout(std::time::Duration::from_secs(5), async {
        loop {
            let blocked: bool = sqlx::query_scalar(
                "SELECT EXISTS (SELECT 1 FROM pg_stat_activity WHERE wait_event_type='Lock'
                   AND query LIKE '%github_remediations%' AND $1=ANY(pg_blocking_pids(pid)))",
            )
            .bind(verifier_pid)
            .fetch_one(&pool)
            .await
            .unwrap();
            if blocked {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("retest link should wait on the locked proof task");
    let locked = sqlx::query_scalar::<_, String>(
        "SELECT id FROM checks WHERE workspace_id=$1 AND id=ANY($2) ORDER BY id FOR UPDATE NOWAIT",
    )
    .bind(&workspace)
    .bind([failed.as_str(), passed.as_str()].as_slice())
    .fetch_all(&mut *verifying)
    .await
    .unwrap();
    assert_eq!(locked.len(), 2);
    verifying.commit().await.unwrap();
    let (status, linked) = tokio::time::timeout(std::time::Duration::from_secs(5), waiting)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(status, StatusCode::CREATED, "{linked}");
    let summary = &linked["exception"]["verifiedRetest"];
    assert_eq!(summary["remediationId"], task_id);
    assert_eq!(summary["proofCheckId"], passed);
    assert_eq!(summary["proofEvidenceRevisionDigest"], proof_digest);
    assert_eq!(summary["proofRunId"], "2");
    assert_eq!(summary["verifiedAt"], verified["proof"]["verifiedAt"]);
    assert_eq!(summary["verifiedByMemberId"], "operator");
    assert_eq!(summary["linkedByMemberId"], "operator");
    let priya = json!({"id":"operator","displayName":"Priya Shah","active":true});
    assert_eq!(summary["verifiedBy"], priya);
    assert_eq!(summary["linkedBy"], priya);
    assert_eq!(linked["eligible"], false);
    let (status, readiness) =
        call(&app, "/api/workspace/readiness/exceptions", &operator, None).await;
    assert_eq!(status, StatusCode::OK, "{readiness}");
    let listed = readiness["exceptions"].as_array().unwrap();
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0]["exceptionId"], exception_id);
    assert_eq!(listed[0]["checkId"], failed);
    assert_eq!(listed[0]["evidenceRevisionDigest"], failed_digest);
    assert_eq!(listed[0]["checkTitle"], original["evidence"]["title"]);
    assert_eq!(listed[0]["hasVerifiedRetest"], true);
    assert_eq!(listed[0]["pinnedCheckResult"], "failed");
    assert_eq!(listed[0]["state"], "approved");
    assert!(!readiness.to_string().contains(&passed));
    // The reviewer approved and the operator linked, so each response names the decider as its own viewer sees
    // people: only an operator sees whether the decider is still active.
    let mut decision_as_operator_sees_it = linked["exception"]["decision"].clone();
    assert_eq!(decision_as_operator_sees_it["decidedBy"]["active"], true);
    decision_as_operator_sees_it["decidedBy"]
        .as_object_mut()
        .unwrap()
        .remove("active");
    assert_eq!(
        decision_as_operator_sees_it,
        approved["exception"]["decision"]
    );
    assert_eq!(
        linked["exception"]["expiresAt"],
        approved["exception"]["expiresAt"]
    );
    assert_eq!(
        call(&app, &link, &operator, Some(input.clone())).await,
        (StatusCode::OK, linked.clone())
    );
    let mut nonce = input.clone();
    nonce["remediationId"] = json!("999");
    assert_eq!(
        call(&app, &link, &operator, Some(nonce)).await,
        (StatusCode::CONFLICT, json!({"error":"request_id_reused"}))
    );
    let mut other = input;
    other["requestId"] = json!("another-link");
    assert_eq!(
        call(&app, &link, &operator, Some(other)).await,
        (
            StatusCode::CONFLICT,
            json!({"error":"retest_already_linked"})
        )
    );
    let (_, review) = call(&app, &read, &reviewer, None).await;
    assert_eq!(
        review["exception"]["verifiedRetest"],
        crate::people::without_status(summary)
    );
    // A member is named from this workspace's profiles only: one who has a name just in another
    // workspace is a member ID with no name here.
    sqlx::query(
        "UPDATE github_remediations SET verified_by='stranger' WHERE workspace_id=$1 AND id=$2",
    )
    .bind(&workspace)
    .bind(task_id.parse::<i64>().unwrap())
    .execute(&pool)
    .await
    .unwrap();
    let (status, stranger) = call(&app, &read, &operator, None).await;
    assert_eq!(status, StatusCode::OK, "{stranger}");
    let retest = &stranger["exception"]["verifiedRetest"];
    assert_eq!(retest["verifiedByMemberId"], "stranger");
    assert_eq!(
        retest["verifiedBy"],
        json!({"id":"stranger","displayName":"","active":false})
    );
    assert_eq!(retest["linkedBy"], priya);
    assert!(!stranger.to_string().contains("Lena Fischer"));
    assert!(!stranger.to_string().contains("Foreign Operator"));
    assert_eq!(
        call(&app, &passed_review, &reviewer, None).await,
        (StatusCode::NOT_FOUND, json!({"error":"not_found"}))
    );
    assert_eq!(
        call(
            &app,
            &format!("{passed_review}/revisions/{proof_digest}"),
            &reviewer,
            None
        )
        .await,
        (StatusCode::NOT_FOUND, json!({"error":"not_found"}))
    );
    let (status, passing_receipt) = call(
        &app,
        &format!("{passed_review}/revisions/{proof_digest}"),
        &operator,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{passing_receipt}");
    assert_eq!(passing_receipt["evidence"], passing["evidence"]);
    let (_, old_receipt) = call(
        &app,
        &format!("{failed_review}/revisions/{failed_digest}"),
        &reviewer,
        None,
    )
    .await;
    assert_eq!(old_receipt["evidence"], original["evidence"]);
    assert_eq!(
        (
            bundle(&app, &failed, &operator, &workspace).await,
            bundle(&app, &passed, &operator, &workspace).await
        ),
        archives
    );
    let count:i64=sqlx::query_scalar("SELECT count(*) FROM access_events WHERE workspace_id=$1 AND check_id=$2 AND kind='check_exception_retest_linked'")
        .bind(&workspace).bind(&failed).fetch_one(&pool).await.unwrap();
    assert_eq!(count, 1);
}

async fn bundle(app: &Router, id: &str, cookie: &str, workspace: &str) -> Vec<u8> {
    let response = app
        .clone()
        .oneshot(
            Request::post(format!("/api/checks/{id}/bundle"))
                .header(header::ORIGIN, ORIGIN)
                .header(header::COOKIE, cookie)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(json!({"workspaceId":workspace}).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        response.headers()[header::CONTENT_TYPE],
        "application/x-tar"
    );
    to_bytes(response.into_body(), 128 * 1024)
        .await
        .unwrap()
        .to_vec()
}
