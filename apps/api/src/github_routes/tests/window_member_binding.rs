use super::harness::{
    MAIN_DATABASE, github_connection, github_source, router, scratch_pool, signed_in_operator,
};
use super::*;

const WINDOW_PATH: &str = "/api/connectors/github/window";

async fn window_events(pool: &sqlx::PgPool, workspace: &str) -> Vec<String> {
    sqlx::query_scalar(
        "SELECT member_id FROM access_events
         WHERE workspace_id = $1 AND kind = 'github_window_collected' ORDER BY id",
    )
    .bind(workspace)
    .fetch_all(pool)
    .await
    .unwrap()
}

#[tokio::test]
#[ignore = "requires openssl and OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn window_capture_is_attributed_to_the_session_member_with_or_without_a_binding() {
    let pool = scratch_pool(MAIN_DATABASE).await;
    let (workspace, member, cookie) = signed_in_operator(&pool, &router(&pool, None)).await;
    let (api, source) = github_source().await;
    let connected = router(&pool, Some(github_connection(&workspace, &api)));
    let window =
        |from: &str, until: &str| json!({"workspaceId": workspace, "from": from, "until": until});

    // Without a binding the capture still belongs to the signed-in operator: the audit
    // event is written from the session, never from the request body.
    let first = post_fixture(
        &connected,
        &cookie,
        WINDOW_PATH,
        window("2026-01-01T00:00:00Z", "2026-01-02T00:00:00Z"),
    )
    .await;
    assert_eq!(
        first,
        (
            StatusCode::OK,
            json!({"status": "complete", "checkpoint": "2026-01-02T00:00:00Z", "captured": 1})
        )
    );
    assert_eq!(
        window_events(&pool, &workspace).await,
        std::slice::from_ref(&member)
    );

    // A binding to another member is refused and leaves no run and no event behind.
    let mut other = window("2026-01-02T00:00:00Z", "2026-01-03T00:00:00Z");
    other["memberId"] = json!("another-operator");
    assert_eq!(
        post_fixture(&connected, &cookie, WINDOW_PATH, other).await,
        (StatusCode::FORBIDDEN, json!({"error": "permission_denied"}))
    );
    let runs: i64 =
        sqlx::query_scalar("SELECT count(*) FROM github_collection_runs WHERE workspace_id = $1")
            .bind(&workspace)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(runs, 1);
    assert_eq!(
        window_events(&pool, &workspace).await,
        std::slice::from_ref(&member)
    );

    // A backfill must name the member it acts for.
    let mut backfill = window("2026-01-02T00:00:00Z", "2026-01-03T00:00:00Z");
    backfill["backfillRunId"] = json!("1");
    assert_eq!(
        post_fixture(&connected, &cookie, WINDOW_PATH, backfill.clone()).await,
        (StatusCode::BAD_REQUEST, json!({"error": "invalid_request"}))
    );
    assert_eq!(window_events(&pool, &workspace).await, [member]);
    source.abort();
}
