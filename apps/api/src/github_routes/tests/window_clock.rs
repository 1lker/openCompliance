use chrono::{Duration, SubsecRound};

use super::harness::{MAIN_DATABASE, router, scratch_pool, signed_in_operator, skewed_pool};
use super::*;

const WINDOW_PATH: &str = "/api/connectors/github/window";

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn window_end_is_compared_with_the_database_clock() {
    let pool = scratch_pool(MAIN_DATABASE).await;
    let (workspace, member, cookie) = signed_in_operator(&pool, &router(&pool, None)).await;
    // The application has no GitHub connection here, so a window that passes the time
    // rule stops at "not found" and one that fails it stops at "invalid window".
    let request = |until: chrono::DateTime<Utc>| {
        json!({
            "workspaceId": workspace, "memberId": member,
            "from": until - Duration::hours(1), "until": until,
        })
    };
    let now = Utc::now().trunc_subsecs(0);

    // The database clock is an hour behind: a window that ended half an hour ago by the
    // application clock has not ended yet.
    let behind = router(&skewed_pool(MAIN_DATABASE, "-1 hour").await, None);
    assert_eq!(
        post_fixture(
            &behind,
            &cookie,
            WINDOW_PATH,
            request(now - Duration::minutes(30))
        )
        .await,
        (
            StatusCode::BAD_REQUEST,
            json!({"error": "invalid_collection_window"})
        )
    );

    // The database clock is an hour ahead: a window that ends in half an hour by the
    // application clock has already ended.
    let ahead = router(&skewed_pool(MAIN_DATABASE, "1 hour").await, None);
    assert_eq!(
        post_fixture(
            &ahead,
            &cookie,
            WINDOW_PATH,
            request(now + Duration::minutes(30))
        )
        .await,
        (StatusCode::NOT_FOUND, json!({"error": "not_found"}))
    );
}
