use super::*;

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn confirms_framework_suggestion_locking_pack_before_control_without_deadlock() {
    let f = Fixture::new(None).await;
    let observed = f.db_now().await - TimeDelta::minutes(10);

    activate_pack(
        &f.app,
        &f.workspace,
        &f.operator,
        SOC2_PACK,
        "act-soc2-lock",
    )
    .await;
    let ctrl_id = create_control(
        &f.app,
        &f.workspace,
        &f.operator,
        "ctrl-lock-order",
        "Lock order verification control",
        "operator",
        None,
    )
    .await;
    let control_id_i64 = ctrl_id.parse::<i64>().unwrap();

    let (status, _) = send_json(
        &f.app,
        Method::PUT,
        SETTINGS,
        &f.operator,
        Some(json!({ "awsAccountId": ACCOUNT_A })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let mut spec = FindingSpec::new(
        ACCOUNT_A,
        "s3_account_level_public_access_blocks",
        "s3",
        "us-east-1",
        observed,
    );
    spec.compliance = Some(json!({ "SOC2": ["cc_6_1"] }));
    let (status, imported) =
        upload_report(&f.app, &f.operator, None, encode_findings(&[spec])).await;
    assert_eq!(status, StatusCode::CREATED, "{imported}");
    let scan_id = imported["import"]["id"].as_str().unwrap().to_owned();

    let (_, suggs) = send_json(
        &f.app,
        Method::GET,
        &format!("{IMPORTS}/{scan_id}/framework-suggestions"),
        &f.operator,
        None,
    )
    .await;
    let suggestion_id = suggs["suggestions"][0]["id"].as_str().unwrap().to_owned();
    let decision_path =
        format!("{IMPORTS}/{scan_id}/framework-suggestions/{suggestion_id}/decision");

    let pack_id: i64 = sqlx::query_scalar(
        "SELECT id FROM framework_packs
         WHERE workspace_id = $1 AND origin = 'shipped'
           AND framework = 'aicpa-soc2-security' AND edition = '2017'",
    )
    .bind(&f.workspace)
    .fetch_one(&f.pool)
    .await
    .unwrap();

    // Tx A holds `FOR UPDATE OF p` on the active framework pack (same first lock as `gaps::map`).
    let mut tx_a = f.pool.begin().await.unwrap();
    let tx_a_pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *tx_a)
        .await
        .unwrap();
    let locked_pack: i64 = sqlx::query_scalar(
        "SELECT p.id FROM framework_packs p
         WHERE p.workspace_id = $1 AND p.id = $2
         FOR UPDATE OF p",
    )
    .bind(&f.workspace)
    .bind(pack_id)
    .fetch_one(&mut *tx_a)
    .await
    .unwrap();
    assert_eq!(locked_pack, pack_id);

    // Launch Tx B (`confirm` decision) concurrently.
    let app_b = f.app.clone();
    let cookie_b = f.operator.clone();
    let payload_b = json!({
        "workspaceId": f.workspace,
        "memberId": "operator",
        "requestId": "lock-order-confirm-330-6",
        "decision": "confirm",
        "controlId": ctrl_id,
        "expectedRevision": 1,
    });
    let tx_b = tokio::spawn(async move {
        send_json(
            &app_b,
            Method::POST,
            &decision_path,
            &cookie_b,
            Some(payload_b),
        )
        .await
    });

    // Wait deterministically until Tx B is blocked on Tx A's `framework_packs` lock.
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(10);
    loop {
        let blocked: bool = sqlx::query_scalar(
            "SELECT EXISTS (
                 SELECT 1
                 FROM pg_stat_activity a
                 WHERE a.pid <> $1
                   AND $1 = ANY(pg_blocking_pids(a.pid))
             )",
        )
        .bind(tx_a_pid)
        .fetch_one(&f.pool)
        .await
        .unwrap();
        if blocked {
            break;
        }
        assert!(
            !tx_b.is_finished(),
            "confirm request finished before blocking on framework_packs lock"
        );
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for confirm request to block on framework_packs lock"
        );
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }

    // Because Tx B locks `framework_packs` BEFORE `program_controls`, Tx A can now acquire
    // `program_controls FOR UPDATE` with zero AB/BA deadlock (`40P01`).
    let locked_control: i64 = sqlx::query_scalar(
        "SELECT id FROM program_controls
         WHERE workspace_id = $1 AND id = $2
         FOR UPDATE",
    )
    .bind(&f.workspace)
    .bind(control_id_i64)
    .fetch_one(&mut *tx_a)
    .await
    .expect("Tx A must acquire program_controls FOR UPDATE without deadlocking");
    assert_eq!(locked_control, control_id_i64);
    tx_a.commit().await.unwrap();

    // Once Tx A commits, Tx B finishes cleanly and confirms the suggestion.
    let (status, confirmed) = tx_b.await.unwrap();
    assert_eq!(status, StatusCode::OK, "{confirmed}");
    assert_eq!(confirmed["suggestion"]["status"], "confirmed");
    assert_eq!(confirmed["suggestion"]["confirmedControlId"], ctrl_id);
}
