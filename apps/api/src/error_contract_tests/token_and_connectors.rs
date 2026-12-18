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
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "CREATE UNIQUE INDEX {index} ON evidence_documents (workspace_id)
         WHERE workspace_id = '{workspace}'"
    )))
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
    sqlx::query(sqlx::AssertSqlSafe(format!("DROP INDEX IF EXISTS {index}")))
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
