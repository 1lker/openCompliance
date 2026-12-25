use chrono::{DateTime, Utc};

use super::harness::{MAIN_DATABASE, router, scratch_pool, signed_in_operator};
use super::*;
use crate::{
    github_approval::{ApprovalSnapshot, CommitSha},
    github_transport::Capture,
};

fn day(offset: i64) -> DateTime<Utc> {
    DateTime::from_timestamp(1_767_225_600 + offset * 86_400, 0).unwrap()
}

fn merged_change(repository_id: u64) -> Capture {
    Capture {
        server: None,
        repository_id: NonZeroU64::new(repository_id),
        snapshot: ApprovalSnapshot {
            author_id: NonZeroU64::new(1),
            merged_at: Some(day(0)),
            head_sha: Some(
                CommitSha::try_from("abcdef0123abcdef0123abcdef0123abcdef0123".to_owned()).unwrap(),
            ),
            reviews_complete: true,
            dismissal_history_complete: true,
            reviews: Some(vec![]),
            dismissals: Some(vec![]),
            labels: None,
            emergency: None,
        },
        review_failure: None,
        dismissal_failure: None,
    }
}

async fn window_in_manifest(router: &Router, cookie: &str, workspace: &str, check: &str) -> Value {
    let response = post_fixture_response(
        router,
        cookie,
        &format!("/api/checks/{check}/bundle"),
        json!({"workspaceId": workspace}),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let archive = to_bytes(response.into_body(), 128 * 1024).await.unwrap();
    let mut tar = tar::Archive::new(archive.as_ref());
    let manifest = tar
        .entries()
        .unwrap()
        .map(Result::unwrap)
        .find(|entry| entry.path_bytes() == b"manifest.json".as_slice())
        .unwrap();
    let manifest: Value = serde_json::from_reader(manifest).unwrap();
    manifest["window"].clone()
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn bundle_reports_the_latest_run_that_recorded_the_change_not_an_earlier_partial_one() {
    let pool = scratch_pool(MAIN_DATABASE).await;
    let router = router(&pool, None);
    let (workspace, _, cookie) = signed_in_operator(&pool, &router).await;
    let repository = Repository {
        owner: "example",
        name: "app",
    };
    let repository_id = 987;
    let installation = NonZeroU64::new(2).unwrap();
    let pull_request = NonZeroU64::new(10).unwrap();
    let window = |captures, failure| WindowCaptures {
        repository_id: NonZeroU64::new(repository_id).unwrap(),
        captures,
        failure,
        fits_before: None,
    };

    // The first attempt reads the change and then hits a rate limit. The second attempt
    // for an overlapping window reads the same change completely. Check IDs are
    // content-addressed, so both runs list the same check.
    let mut tx = pool.begin().await.unwrap();
    let partial = github_window_store::record(
        &mut tx,
        None,
        &workspace,
        installation,
        &repository,
        day(0)..day(2),
        window(
            vec![(pull_request, merged_change(repository_id))],
            Some(SourceError::RateLimited),
        ),
    )
    .await
    .unwrap();
    assert!(!partial.complete);
    let complete = github_window_store::record(
        &mut tx,
        None,
        &workspace,
        installation,
        &repository,
        day(0)..day(1),
        window(vec![(pull_request, merged_change(repository_id))], None),
    )
    .await
    .unwrap();
    assert!(complete.complete);
    assert_eq!(partial.check_ids, complete.check_ids);
    tx.commit().await.unwrap();
    let check = &complete.check_ids[0];

    let reported = window_in_manifest(&router, &cookie, &workspace, check).await;
    assert_eq!(
        reported,
        json!({"from": day(0), "until": day(1), "complete": true}),
        "the bundle must describe the complete run that superseded the partial one"
    );

    // A change that only a partial run recorded keeps reporting that run as incomplete.
    let other_pull_request = NonZeroU64::new(11).unwrap();
    let mut only_partial = merged_change(repository_id);
    only_partial.snapshot.merged_at = Some(day(1));
    let mut tx = pool.begin().await.unwrap();
    let partial = github_window_store::record(
        &mut tx,
        None,
        &workspace,
        installation,
        &repository,
        day(1)..day(3),
        window(
            vec![(other_pull_request, only_partial)],
            Some(SourceError::Unavailable),
        ),
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();
    assert!(!partial.complete);
    assert_eq!(
        window_in_manifest(&router, &cookie, &workspace, &partial.check_ids[0]).await,
        json!({"from": day(1), "until": day(3), "complete": false})
    );
}
