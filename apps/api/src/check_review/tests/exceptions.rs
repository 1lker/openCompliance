use std::num::NonZeroU64;

use chrono::{Duration, Utc};

use super::*;
use crate::{
    github_approval::Outcome,
    github_store,
    github_transport::{Capture, Repository},
};

async fn login(
    app: &Router,
    pool: &PgPool,
    workspace: &str,
    member: &str,
    role: Role,
    check: Option<&str>,
) -> String {
    sign_in(
        app,
        crate::members::codes::issue_code(pool, workspace, member, role, check)
            .await
            .unwrap(),
    )
    .await
}

async fn failed_check(pool: &PgPool, workspace: &str, number: u64, example: bool) -> String {
    if example {
        failed_change_check(pool, workspace, number, None)
    } else {
        failed_change_check(
            pool,
            workspace,
            number,
            Some((("fixture", "approval"), NonZeroU64::new(61))),
        )
    }
    .await
}

/// Records a failed GitHub change check of pull request `number` and returns its ID: in
/// `repository`, a slug with GitHub's repository ID (none for a capture made before the ID was
/// recorded), or in the labeled example's repository when `None`.
async fn failed_change_check(
    pool: &PgPool,
    workspace: &str,
    number: u64,
    repository: Option<((&str, &str), Option<NonZeroU64>)>,
) -> String {
    let snapshot = serde_json::from_value(json!({"authorId":1,"mergedAt":"2026-01-08T12:00:00Z",
        "headSha":"abcdabcdabcdabcdabcdabcdabcdabcdabcdabcd","reviewsComplete":true,
        "dismissalHistoryComplete":true,"reviews":[],"dismissals":[]}))
    .unwrap();
    let mut tx = pool.begin().await.unwrap();
    let number = NonZeroU64::new(number).unwrap();
    let captured = match repository {
        None => github_store::store_example(&mut tx, None, workspace, number, snapshot).await,
        Some(((owner, name), id)) => {
            github_store::store_capture(
                &mut tx,
                None,
                workspace,
                &Repository { owner, name },
                number,
                Capture {
                    server: None,
                    repository_id: id,
                    snapshot,
                    review_failure: None,
                    dismissal_failure: None,
                },
            )
            .await
        }
    }
    .unwrap();
    assert_eq!(captured.outcome, Outcome::Failed);
    tx.commit().await.unwrap();
    captured.check_id
}

async fn digest(app: &Router, operator: &str, check_id: &str) -> String {
    let (status, review) = call(
        app,
        &format!("/api/checks/{check_id}/review"),
        operator,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{review}");
    assert_eq!(review["evidence"]["status"], "failed");
    review["evidenceRevisionDigest"]
        .as_str()
        .unwrap()
        .to_owned()
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_EXAMPLE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn bundled_failed_example_requires_explicit_example_mode_for_exception_actions() {
    let pool =
        crate::test_support::connect_and_migrate_env("OPEN_COMPLIANCE_EXAMPLE_TEST_DATABASE_URL")
            .await;
    crate::approval_example::seed(&pool, None).await.unwrap();
    let workspace = crate::access::WORKSPACE;
    let mut state = AppState {
        pool: pool.clone(),
        evidence_store: None,
        access: AccessPolicy::new(ORIGIN, false, false).unwrap(),
        oidc: None,
        github: None,
    };
    let default_app = crate::app(state.clone(), Path::new("unused"));
    let operator = login(
        &default_app,
        &pool,
        workspace,
        "example-operator",
        Role::Operator,
        None,
    )
    .await;
    let (_, list) = call(
        &default_app,
        "/api/check-summaries?limit=100",
        &operator,
        None,
    )
    .await;
    let failed = list["checks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|check| check["status"] == "failed")
        .unwrap();
    let id = failed["id"].as_str().unwrap();
    let digest = digest(&default_app, &operator, id).await;
    let route = format!("/api/checks/{id}/exceptions");
    let read = format!("{route}?evidenceRevisionDigest={digest}");
    let input = json!({"workspaceId":workspace,"memberId":"example-operator","requestId":"example-exception",
        "evidenceRevisionDigest":digest,"ownerMemberId":"example-operator",
        "reasonCode":"RESIDUAL_RISK_WITHIN_APPETITE","reason":"Exercise the labeled example only.",
        "expiresAt":(Utc::now()+Duration::days(1)).to_rfc3339()});
    let (_, disabled) = call(&default_app, &read, &operator, None).await;
    assert_eq!(disabled["eligible"], false);
    assert_eq!(
        call(&default_app, &route, &operator, Some(input.clone())).await,
        (
            StatusCode::CONFLICT,
            json!({"error":"exception_not_eligible"})
        )
    );
    state.access.approval_example = true;
    let example_app = crate::app(state, Path::new("unused"));
    let (status, pending) = call(&example_app, &route, &operator, Some(input)).await;
    assert_eq!(status, StatusCode::CREATED, "{pending}");
    assert_eq!(pending["eligible"], true);
    assert_eq!(pending["exception"]["state"], "pending");
    let (_, denied) = call(&default_app, &read, &operator, None).await;
    assert_eq!(denied["eligible"], false);
    // Without example mode no decision can be made on it, and nothing else about it changes.
    let mut undecidable = pending["exception"].clone();
    undecidable["state"] = json!("undecidable");
    assert_eq!(denied["exception"], undecidable);
}

mod compensating_control;
mod internal_approval;
