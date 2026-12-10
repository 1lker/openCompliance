use super::harness::*;
use super::*;

async fn send_token_upload(
    app: &Router,
    control_id: &str,
    token: &str,
    evidence_on: NaiveDate,
    (key, title, bytes): (&str, &str, &[u8]),
) -> (StatusCode, Value) {
    let digest = evidence_store::sha256(bytes);
    let uri = format!(
        "/api/v1/controls/{control_id}/files?title={title}&classification=internal\
         &fileName={key}.pdf&sha256=sha256:{digest}&evidenceOn={evidence_on}"
    );
    let response = app
        .clone()
        .oneshot(
            Request::post(uri)
                .header(header::AUTHORIZATION, format!("Bearer {token}"))
                .header(header::CONTENT_TYPE, "application/pdf")
                .header("Idempotency-Key", key)
                .body(Body::from(bytes.to_vec()))
                .unwrap(),
        )
        .await
        .unwrap();
    let status = response.status();
    let body = to_bytes(response.into_body(), 128 * 1024).await.unwrap();
    let json: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
    (status, json)
}

async fn run_evidence_upload_preserves_non_idempotency_409_conflicts() {
    let url = test_database_url();
    ScratchDatabase::run_scratch_pool(&url, "oc_err_upload", 5, |scratch| async move {
        open_compliance_migrations::MIGRATOR
            .run(scratch.pool())
            .await
            .unwrap();
        evidence_upload_preserves_non_idempotency_409_conflicts_in_scratch(scratch).await;
    })
    .await;
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn evidence_upload_preserves_non_idempotency_409_conflicts() {
    run_evidence_upload_preserves_non_idempotency_409_conflicts().await;
}

async fn evidence_upload_preserves_non_idempotency_409_conflicts_in_scratch(scratch: ScratchPool) {
    let harness = TestHarness::from_scratch(&scratch).await;
    let pool = &harness.pool;
    let app = &harness.app;
    let workspace = &harness.workspace;
    let operator = &harness.operator;
    let dates = &harness.dates;

    let (ctrl_status, ctrl_body) = send_json(
        app,
        Method::POST,
        "/api/controls",
        operator,
        json!({
            "workspaceId": workspace,
            "memberId": "priya",
            "requestId": "req-upload-ctrl",
            "title": "Evidence upload conflict test",
            "objective": "Verify non-idempotency 409 conflicts keep ErrorCode::Conflict",
            "scope": "Production",
            "ownerMemberId": "priya",
            "applicability": "applicable",
            "nextReviewOn": dates.next_review_on
        }),
    )
    .await;
    assert_eq!(ctrl_status, StatusCode::CREATED, "{ctrl_body}");
    let control_id = ctrl_body["control"]["id"].as_str().unwrap();

    let (tok_status, tok_body) = send_json(
        app,
        Method::POST,
        "/api/api-tokens",
        operator,
        json!({
            "requestId": "req-upload-token",
            "name": "Upload conflict token",
            "scopes": ["upload_evidence"],
            "controls": [control_id],
            "expiresOn": dates.expires_on
        }),
    )
    .await;
    assert_eq!(tok_status, StatusCode::OK, "{tok_body}");
    let token = tok_body["value"].as_str().unwrap();

    // First upload succeeds and creates one evidence_documents row in this workspace.
    let (first_status, first_body) = send_token_upload(
        app,
        control_id,
        token,
        dates.past_week,
        (
            "upload-key-1",
            "First",
            b"%PDF-1.7\n% first upload fixture\n".as_slice(),
        ),
    )
    .await;
    assert_eq!(first_status, StatusCode::CREATED, "{first_body}");

    // Trigger a non-idempotency 23505 conflict on evidence_documents for a fresh idempotency key.
    let tag = &workspace[..12];
    let index = format!("fixture_unique_ev_docs_{tag}");
    sqlx::query(&format!(
        "CREATE UNIQUE INDEX {index} ON evidence_documents (workspace_id)
         WHERE workspace_id = '{workspace}'"
    ))
    .execute(pool)
    .await
    .unwrap();
    let (db_conflict_status, db_conflict_body) = send_token_upload(
        app,
        control_id,
        token,
        dates.past_week,
        (
            "upload-key-2",
            "Second",
            b"%PDF-1.7\n% second upload fixture\n".as_slice(),
        ),
    )
    .await;
    sqlx::query(&format!("DROP INDEX IF EXISTS {index}"))
        .execute(pool)
        .await
        .unwrap();
    assert_eq!(
        (db_conflict_status, db_conflict_body["error"].as_str()),
        (StatusCode::CONFLICT, Some("conflict")),
        "non-idempotency DB 409 must keep conflict, got {db_conflict_status} {db_conflict_body}"
    );

    // Genuine key reuse with a different payload still returns 409 idempotency_key_reused.
    let (reused_status, reused_body) = send_token_upload(
        app,
        control_id,
        token,
        dates.past_week,
        (
            "upload-key-1",
            "Changed",
            b"%PDF-1.7\n% mismatched replay fixture\n".as_slice(),
        ),
    )
    .await;
    assert_eq!(
        (reused_status, reused_body["error"].as_str()),
        (StatusCode::CONFLICT, Some("idempotency_key_reused")),
        "genuine key reuse must return idempotency_key_reused, got {reused_status} {reused_body}"
    );
}

async fn send_form_redirect(
    app: &Router,
    path: &str,
    cookie: &str,
    form: &str,
) -> (StatusCode, Option<String>) {
    let response = app
        .clone()
        .oneshot(
            Request::post(path)
                .header(header::ORIGIN, ORIGIN)
                .header(header::COOKIE, cookie)
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(form.to_owned()))
                .unwrap(),
        )
        .await
        .unwrap();
    let status = response.status();
    let location = response
        .headers()
        .get(header::LOCATION)
        .and_then(|value| value.to_str().ok())
        .map(str::to_owned);
    (status, location)
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn aws_connector_real_router_error_paths() {
    let harness = TestHarness::new().await;
    let aws_values = std::collections::HashMap::from([
        ("OPEN_COMPLIANCE_AWS_WORKSPACE", harness.workspace.clone()),
        ("OPEN_COMPLIANCE_AWS_ACCOUNT_ID", "111122223333".to_owned()),
    ]);
    let aws_config = crate::aws_connector::Config::from_settings(
        |key| aws_values.get(key).cloned(),
        false,
        true,
    )
    .unwrap()
    .unwrap();
    let app = harness.app.clone().layer(Extension(aws_config));

    let (status, body) = send_json(
        &app,
        Method::POST,
        "/api/connectors/aws/schedule",
        &harness.operator,
        json!({
            "workspaceId": harness.workspace,
            "memberId": "priya",
            "intervalHours": 0,
            "enabled": true
        }),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body, json!({ "error": "invalid_schedule_interval" }));

    let (status, body) = send_json(
        &app,
        Method::POST,
        "/api/connectors/aws/schedule",
        &harness.operator,
        json!({}),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body, json!({ "error": "invalid_request" }));

    let (status, body) = send_json(
        &app,
        Method::POST,
        "/api/connectors/aws/runs",
        &harness.operator,
        json!({
            "workspaceId": harness.workspace,
            "memberId": "someone-else"
        }),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(body, json!({ "error": "permission_denied" }));

    sqlx::query(
        "INSERT INTO aws_check_schedules
             (workspace_id, interval_hours, enabled, next_due_at, lease_until, claim_fence,
              updated_by_member_id)
         VALUES ($1, 24, true, statement_timestamp() + interval '24 hours',
                 statement_timestamp() + interval '170 seconds', 1, 'priya')",
    )
    .bind(&harness.workspace)
    .execute(&harness.pool)
    .await
    .unwrap();
    let (status, body) = send_json(
        &app,
        Method::POST,
        "/api/connectors/aws/runs",
        &harness.operator,
        json!({
            "workspaceId": harness.workspace,
            "memberId": "priya"
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(body, json!({ "error": "aws_run_in_progress" }));

    let (status, body) = send_json(
        &harness.app,
        Method::POST,
        "/api/connectors/aws/schedule",
        &harness.operator,
        json!({
            "workspaceId": harness.workspace,
            "memberId": "priya",
            "intervalHours": 24,
            "enabled": true
        }),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(body, json!({ "error": "not_found" }));
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn azure_connector_real_router_error_paths() {
    let harness = TestHarness::new().await;
    let azure_config = Arc::new(crate::azure::Config {
        workspace: harness.workspace.clone(),
        tenant_id: "2b7e9c41-5d3a-4f68-b0c2-71a9e8d4f356".to_owned(),
        subscriptions: vec!["0a1b2c3d-1111-4a5b-8c9d-0e1f2a3b4c01".to_owned()],
        credentials: crate::azure::Credentials::ClientSecret {
            client_id: "4c8e2f17-9a3b-4d61-8e05-b7f2a1c9d340".to_owned(),
            file: PathBuf::from("/nonexistent/open-compliance-azure-secret"),
        },
        parameters: crate::azure::Parameters::default(),
    });
    let app = harness.app.clone().layer(Extension(azure_config.clone()));

    let (status, body) = send_json(
        &app,
        Method::PUT,
        "/api/connectors/azure/schedule",
        &harness.operator,
        json!({ "intervalHours": 0, "enabled": true }),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body, json!({ "error": "invalid_schedule_interval" }));

    let (status, body) = send_json(
        &app,
        Method::PUT,
        "/api/connectors/azure/schedule",
        &harness.operator,
        json!({}),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body, json!({ "error": "invalid_request" }));

    let mut tx = harness.pool.begin().await.unwrap();
    crate::azure::schedule::claim_requested(&mut tx, &azure_config, "priya")
        .await
        .unwrap()
        .unwrap();
    tx.commit().await.unwrap();
    let (status, body) = send_json(
        &app,
        Method::POST,
        "/api/connectors/azure/runs",
        &harness.operator,
        Value::Null,
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(body, json!({ "error": "azure_run_in_progress" }));

    let (status, body) = send_json(
        &harness.app,
        Method::PUT,
        "/api/connectors/azure/schedule",
        &harness.operator,
        json!({ "intervalHours": 24, "enabled": true }),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(body, json!({ "error": "not_found" }));
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn entra_connector_real_router_error_paths() {
    let harness = TestHarness::new().await;
    let entra_config = Arc::new(crate::entra::Config {
        workspace: harness.workspace.clone(),
        tenant_id: "2b7e9c41-5d3a-4f68-b0c2-71a9e8d4f356".to_owned(),
        accounts: vec!["0a1b2c3d-1111-4a5b-8c9d-0e1f2a3b4c01".to_owned()],
        credentials: crate::entra::Credentials::ClientSecret {
            client_id: "4c8e2f17-9a3b-4d61-8e05-b7f2a1c9d340".to_owned(),
            file: PathBuf::from("/nonexistent/open-compliance-entra-secret"),
        },
    });
    let app = harness.app.clone().layer(Extension(entra_config.clone()));

    let (status, body) = send_json(
        &app,
        Method::PUT,
        "/api/connectors/entra/schedule",
        &harness.operator,
        json!({ "intervalHours": 0, "enabled": true }),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body, json!({ "error": "invalid_schedule_interval" }));

    let (status, body) = send_json(
        &app,
        Method::PUT,
        "/api/connectors/entra/schedule",
        &harness.operator,
        json!({}),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body, json!({ "error": "invalid_request" }));

    let mut tx = harness.pool.begin().await.unwrap();
    crate::entra::schedule::claim_requested(&mut tx, &entra_config, "priya")
        .await
        .unwrap()
        .unwrap();
    tx.commit().await.unwrap();
    let (status, body) = send_json(
        &app,
        Method::POST,
        "/api/connectors/entra/runs",
        &harness.operator,
        Value::Null,
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(body, json!({ "error": "entra_run_in_progress" }));

    let (status, body) = send_json(
        &harness.app,
        Method::POST,
        "/api/connectors/entra/runs",
        &harness.operator,
        Value::Null,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(body, json!({ "error": "not_found" }));
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn google_cloud_connector_real_router_error_paths() {
    let harness = TestHarness::new().await;
    let gcp_config = Arc::new(crate::google_cloud::Config {
        workspace: harness.workspace.clone(),
        scope: crate::google_cloud::Scope::Projects(vec!["northwind-prod-421".to_owned()]),
        credentials: crate::google_cloud::auth::Credentials::KeyFile(PathBuf::from(
            "/nonexistent/open-compliance-gcp.json",
        )),
        parameters: crate::google_cloud::Parameters::default(),
    });
    let app = harness.app.clone().layer(Extension(gcp_config.clone()));

    let (status, body) = send_json(
        &app,
        Method::PUT,
        "/api/connectors/google-cloud/schedule",
        &harness.operator,
        json!({ "intervalHours": 0, "enabled": true }),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body, json!({ "error": "invalid_schedule_interval" }));

    let (status, body) = send_json(
        &app,
        Method::PUT,
        "/api/connectors/google-cloud/schedule",
        &harness.operator,
        json!({}),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body, json!({ "error": "invalid_request" }));

    let mut tx = harness.pool.begin().await.unwrap();
    crate::google_cloud::schedule::claim_requested(&mut tx, &gcp_config, "priya")
        .await
        .unwrap()
        .unwrap();
    tx.commit().await.unwrap();
    let (status, body) = send_json(
        &app,
        Method::POST,
        "/api/connectors/google-cloud/runs",
        &harness.operator,
        Value::Null,
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(body, json!({ "error": "google_cloud_run_in_progress" }));

    let (status, body) = send_json(
        &harness.app,
        Method::POST,
        "/api/connectors/google-cloud/runs",
        &harness.operator,
        Value::Null,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(body, json!({ "error": "not_found" }));
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn slack_connector_real_router_error_paths() {
    let harness = TestHarness::new().await;
    let slack_client =
        crate::slack_connector::client::Slack::new(Url::parse("http://127.0.0.1/").unwrap())
            .unwrap();
    let slack_config = crate::slack_connector::Config::fixture(
        harness.workspace.clone(),
        crate::slack_connector::Install::OAuth {
            client_id: "1111.2222".to_owned(),
            client_secret: crate::slack_connector::ClientSecret::new(
                "northwind-client-secret".to_owned(),
            ),
            redirect_uri: "https://compliance.northwind.example/api/connectors/slack/callback"
                .to_owned(),
        },
        slack_client,
    );
    let app = harness.app.clone().layer(Extension(slack_config));

    let (status, body) = send_json(
        &app,
        Method::POST,
        "/api/connectors/slack/schedule",
        &harness.operator,
        json!({ "intervalHours": 0, "maxOwnersAndAdmins": null }),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body, json!({ "error": "invalid_slack_schedule" }));

    let (status, body) = send_json(
        &app,
        Method::POST,
        "/api/connectors/slack/schedule",
        &harness.operator,
        json!({}),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body, json!({ "error": "invalid_slack_connection" }));

    let (status, body) = send_json(
        &app,
        Method::POST,
        "/api/connectors/slack/start",
        &harness.operator,
        json!({
            "intervalHours": 24,
            "maxOwnersAndAdmins": null,
            "enterpriseInstall": true
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(
        body,
        json!({ "error": "slack_enterprise_install_unavailable" })
    );

    let (status, body) = send_json(
        &app,
        Method::POST,
        "/api/connectors/slack/run",
        &harness.operator,
        Value::Null,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(body, json!({ "error": "not_found" }));

    // Real-router OAuth /complete error forwarding: malformed callback, mismatched team, and
    // upstream Slack identity violating a slack_connections CHECK constraint (must stay
    // access_unavailable and log tracing::error!, never silently map to invalid_request).
    let (status, location) = send_form_redirect(
        &app,
        "/api/connectors/slack/complete",
        &harness.operator,
        "state=not-a-valid-state&code=1111.2222.abcdef",
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    assert_eq!(
        location.as_deref(),
        Some("/slack?slackError=invalid_slack_connection")
    );

    let (mock_slack, slack_calls) = start_mock_slack(vec![
        (
            "oauth.v2.access",
            json!({
                "ok": true,
                "authed_user": {
                    "access_token": "xoxp-1111-2222-3333-northwind",
                    "scope": "users:read,users:read.email"
                },
                "team": { "id": "T0OTHER" },
                "enterprise": null,
                "is_enterprise_install": false
            }),
        ),
        ("auth.revoke", json!({ "ok": true })),
        (
            "oauth.v2.access",
            json!({
                "ok": true,
                "authed_user": {
                    "access_token": "xoxp-1111-2222-3333-northwind",
                    "scope": "users:read,users:read.email"
                },
                "team": { "id": "T0NORTHWIND" },
                "enterprise": null,
                "is_enterprise_install": false
            }),
        ),
        (
            "auth.test",
            json!({
                "ok": true,
                "team_id": "T0NORTHWIND",
                "team": "A".repeat(300)
            }),
        ),
        ("auth.revoke", json!({ "ok": true })),
    ])
    .await;
    let oauth_config = crate::slack_connector::Config::fixture(
        harness.workspace.clone(),
        crate::slack_connector::Install::OAuth {
            client_id: "1111.2222".to_owned(),
            client_secret: crate::slack_connector::ClientSecret::new(
                "northwind-client-secret".to_owned(),
            ),
            redirect_uri: "https://compliance.northwind.example/api/connectors/slack/callback"
                .to_owned(),
        },
        mock_slack,
    );
    let oauth_app = harness.app.clone().layer(Extension(oauth_config));

    let start_oauth = || async {
        let (start_status, start_body) = send_json(
            &oauth_app,
            Method::POST,
            "/api/connectors/slack/start",
            &harness.operator,
            json!({ "intervalHours": 24, "maxOwnersAndAdmins": null }),
        )
        .await;
        assert_eq!(start_status, StatusCode::OK, "{start_body}");
        let url = Url::parse(start_body["authorizationUrl"].as_str().unwrap()).unwrap();
        url.query_pairs()
            .find(|(key, _)| key == "state")
            .unwrap()
            .1
            .into_owned()
    };

    let state_mismatch = start_oauth().await;
    let (status, location) = send_form_redirect(
        &oauth_app,
        "/api/connectors/slack/complete",
        &harness.operator,
        &format!("state={state_mismatch}&code=1111.2222.abcdef"),
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    assert_eq!(
        location.as_deref(),
        Some("/slack?slackError=slack_team_mismatch")
    );

    let state_oversized_team = start_oauth().await;
    let logs = LogBuffer::default();
    let subscriber = error_log_subscriber(logs.clone());
    let (status, location) = send_form_redirect(
        &oauth_app,
        "/api/connectors/slack/complete",
        &harness.operator,
        &format!("state={state_oversized_team}&code=1111.2222.abcdef"),
    )
    .with_subscriber(subscriber)
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    assert_eq!(
        location.as_deref(),
        Some("/slack?slackError=access_unavailable"),
        "OAuth complete DB constraint from Slack identity must report access_unavailable"
    );
    let logged = logs.text();
    assert!(
        logged.contains("ERROR") && logged.contains("access_unavailable"),
        "OAuth complete DB constraint failure must log tracing::error!; got: {logged:?}"
    );
    let stored: i64 =
        sqlx::query_scalar("SELECT count(*) FROM slack_connections WHERE workspace_id = $1")
            .bind(&harness.workspace)
            .fetch_one(&harness.pool)
            .await
            .unwrap();
    assert_eq!(stored, 0);
    let revokes = slack_calls
        .lock()
        .unwrap()
        .iter()
        .filter(|method| method.as_str() == "auth.revoke")
        .count();
    assert_eq!(revokes, 2);

    // Real-router TokenFile /start when upstream Slack identity violates the slack_connections
    // team_name length CHECK constraint: must return 500 access_unavailable and log
    // tracing::error!, never silently map to 400 invalid_request.
    let (token_file_slack, _) = start_mock_slack(vec![(
        "auth.test",
        json!({
            "ok": true,
            "team_id": "T0NORTHWIND",
            "team": "A".repeat(300)
        }),
    )])
    .await;
    let token_file_config = crate::slack_connector::Config::fixture(
        harness.workspace.clone(),
        crate::slack_connector::Install::TokenFile(
            crate::slack_connector::client::UserToken::parse("xoxp-1111-2222-3333-northwind")
                .unwrap(),
        ),
        token_file_slack,
    );
    let token_file_app = harness.app.clone().layer(Extension(token_file_config));
    let logs = LogBuffer::default();
    let subscriber = error_log_subscriber(logs.clone());
    let (status, body) = send_json(
        &token_file_app,
        Method::POST,
        "/api/connectors/slack/start",
        &harness.operator,
        json!({ "intervalHours": 24, "maxOwnersAndAdmins": null }),
    )
    .with_subscriber(subscriber)
    .await;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(body, json!({ "error": "access_unavailable" }));
    let logged = logs.text();
    assert!(
        logged.contains("ERROR") && logged.contains("access_unavailable"),
        "TokenFile start DB constraint from Slack identity must log tracing::error!; got: {logged:?}"
    );
    let stored: i64 =
        sqlx::query_scalar("SELECT count(*) FROM slack_connections WHERE workspace_id = $1")
            .bind(&harness.workspace)
            .fetch_one(&harness.pool)
            .await
            .unwrap();
    assert_eq!(stored, 0);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn ddl_isolation_error_contract_upload_conflict_does_not_block_shared_main_readers() {
    crate::test_support::ddl_isolation_tests::assert_isolated_from_shared_table_reader(
        "evidence_documents",
        run_evidence_upload_preserves_non_idempotency_409_conflicts,
        "SELECT count(*) FROM pg_indexes
         WHERE schemaname = 'public'
           AND tablename = 'evidence_documents'
           AND indexname LIKE 'fixture_unique_ev_docs_%'",
    )
    .await;
}
