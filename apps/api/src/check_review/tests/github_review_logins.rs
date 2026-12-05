use std::num::NonZeroU64;

use super::*;
use crate::{
    github_store,
    github_transport::{Capture, Repository},
};

const HEAD: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
/// The sentence a capture made before reviewers' logins were stored holds for its review.
const BEFORE_LOGINS: &str = "GitHub records review #3 by actor #2 as approved. Reviewed commit aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.";

/// A merged pull request with one approval by account 2 (not the author, account 1).
async fn capture(pool: &PgPool, workspace: &str, number: u64, login: Option<&str>) -> String {
    let mut review = json!({"id":3,"reviewerId":2,"submittedAt":"2026-01-08T10:00:00Z",
        "state":"approved","commitSha":HEAD});
    if let Some(login) = login {
        review["reviewerLogin"] = json!(login);
    }
    let snapshot = serde_json::from_value(json!({"authorId":1,"mergedAt":"2026-01-08T12:00:00Z",
        "headSha":HEAD,"reviewsComplete":true,"dismissalHistoryComplete":true,
        "reviews":[review],"dismissals":[]}))
    .unwrap();
    let mut tx = pool.begin().await.unwrap();
    let stored = github_store::store_capture(
        &mut tx,
        None,
        workspace,
        &Repository {
            owner: "fixture",
            name: "approval",
        },
        NonZeroU64::new(number).unwrap(),
        Capture {
            repository_id: NonZeroU64::new(61),
            snapshot,
            review_failure: None,
            dismissal_failure: None,
        },
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();
    stored.check_id
}

/// Everything stored for a capture: its record, its observations and its check row.
async fn stored(pool: &PgPool, workspace: &str, check: &str) -> Vec<String> {
    sqlx::query_scalar(
        "SELECT record::text FROM github_change_captures WHERE workspace_id = $1 AND check_id = $2
         UNION ALL
         SELECT row(checks.*)::text FROM checks WHERE workspace_id = $1 AND id = $2
         UNION ALL
         (SELECT row(observations.*)::text FROM observations
          WHERE workspace_id = $1 AND check_id = $2 ORDER BY id)",
    )
    .bind(workspace)
    .bind(check)
    .fetch_all(pool)
    .await
    .unwrap()
}

async fn export(app: &Router, workspace: &str, operator: &str, check: &str) -> Vec<u8> {
    let response = send(
        app,
        &format!("/api/checks/{check}/export"),
        Some(operator),
        ORIGIN,
        Some(json!({"workspaceId": workspace})),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    to_bytes(response.into_body(), 128 * 1024)
        .await
        .unwrap()
        .to_vec()
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn a_capture_made_before_logins_were_stored_keeps_its_bytes_revision_and_disposition() {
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
    let app = crate::app(
        AppState {
            pool: pool.clone(),
            evidence_store: None,
            access: AccessPolicy::new(ORIGIN, false, false).unwrap(),
            oidc: None,
            github: None,
        },
        Path::new("unused"),
    );
    let operator = sign_in(
        &app,
        crate::members::codes::issue_code(&pool, &workspace, "operator", Role::Operator, None)
            .await
            .unwrap(),
    )
    .await;

    // The capture as the previous release left it: no login in its record, and its sentence.
    let before = capture(&pool, &workspace, 7, None).await;
    sqlx::query(
        "UPDATE observations SET detail = $3, identifiers = NULL WHERE workspace_id = $1 AND id = $2",
    )
        .bind(&workspace)
        .bind(format!("{before}:review-0"))
        .bind(BEFORE_LOGINS)
        .execute(&pool)
        .await
        .unwrap();
    let auditor = sign_in(
        &app,
        crate::members::codes::issue_code(
            &pool,
            &workspace,
            "auditor",
            Role::Reviewer,
            Some(&before),
        )
        .await
        .unwrap(),
    )
    .await;
    let review = format!("/api/checks/{before}/review");
    let (status, read) = call(&app, &review, &auditor, None).await;
    assert_eq!(status, StatusCode::OK, "{read}");
    let revision = read["evidenceRevisionDigest"].as_str().unwrap().to_owned();
    let sentences: Vec<&str> = read["evidence"]["observations"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|observation| observation["label"] == "Pull request review")
        .map(|observation| observation["detail"].as_str().unwrap())
        .collect();
    assert_eq!(sentences, [BEFORE_LOGINS]);
    let accepted = action(
        &workspace,
        "auditor",
        &revision,
        "accept-before",
        json!({"disposition":"accepted","rationale":"Approved the final commit."}),
    );
    let (status, recorded) = call(
        &app,
        &format!("{review}/disposition"),
        &auditor,
        Some(accepted),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{recorded}");
    assert_eq!(recorded["disposition"], "accepted");
    let exported = export(&app, &workspace, &operator, &before).await;
    let kept = stored(&pool, &workspace, &before).await;

    // The collector now sends the login with the same pull request. It is the same revision: no
    // new check, and nothing stored for the old one is written again.
    assert_eq!(capture(&pool, &workspace, 7, Some("octocat")).await, before);
    assert_eq!(stored(&pool, &workspace, &before).await, kept);
    let checks: i64 = sqlx::query_scalar("SELECT count(*) FROM checks WHERE workspace_id = $1")
        .bind(&workspace)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(checks, 1);

    // A pull request captured now names its reviewer by login, beside the account ID.
    let after = capture(&pool, &workspace, 8, Some("octocat")).await;
    assert_ne!(after, before);
    let record = stored(&pool, &workspace, &after).await.join("\n");
    assert!(
        record.contains(r#""reviewerLogin": "octocat""#) && record.contains(r#""reviewerId": 2"#)
    );
    let (status, current) = call(&app, &format!("/api/checks/{after}"), &operator, None).await;
    assert_eq!(status, StatusCode::OK, "{current}");
    let details: Vec<&str> = current["check"]["observations"]
        .as_array()
        .unwrap()
        .iter()
        .map(|observation| observation["detail"].as_str().unwrap())
        .collect();
    let sentence =
        format!("GitHub records a review by octocat as approved. Reviewed commit {HEAD}.");
    assert!(details.contains(&sentence.as_str()), "{details:?}");
    assert!(details.iter().all(|detail| !detail.contains("actor #")));
    // The account and the review number are kept for the check's Details, never in the sentence.
    let review_observation = |read: &Value| {
        read["check"]["observations"]
            .as_array()
            .unwrap()
            .iter()
            .find(|observation| observation["label"] == "Pull request review")
            .unwrap()
            .clone()
    };
    assert_eq!(
        review_observation(&current)["identifiers"],
        json!([{"label":"GitHub account","value":"2"},{"label":"Review","value":"3"}])
    );
    // The earlier capture is served as it was: its observation carries no identifiers.
    let (status, earlier) = call(&app, &format!("/api/checks/{before}"), &operator, None).await;
    assert_eq!(status, StatusCode::OK, "{earlier}");
    assert!(review_observation(&earlier).get("identifiers").is_none());

    // The earlier capture exports the same bytes, under the same revision and disposition.
    assert_eq!(export(&app, &workspace, &operator, &before).await, exported);
    let (status, reread) = call(&app, &review, &auditor, None).await;
    assert_eq!(status, StatusCode::OK, "{reread}");
    assert_eq!(reread["evidenceRevisionDigest"], revision.as_str());
    assert_eq!(reread["disposition"], "accepted");
    assert_eq!(reread["dispositionHistory"].as_array().unwrap().len(), 1);
}
