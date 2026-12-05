//! Fake-provider kit every connector rule must pass.

use std::num::NonZeroU64;

use chrono::{DateTime, Utc};
use open_compliance_api::google_workspace::{
    AccountObservation, Scope, SourceError as GoogleError,
};
use sqlx::{PgPool, Postgres, Transaction};

use crate::{
    access,
    connector_contract::{google, health::HealthChange, health::HealthState, store},
    github_approval::{ApprovalSnapshot, CommitSha, Review, ReviewState},
    github_store,
    github_transport::{Capture, Repository, SourceError as GitHubError},
};

#[derive(Clone, Copy, Debug)]
enum Scenario {
    Empty,
    MultiPage,
    DuplicateDelivery,
    RevokedBeforeRead,
    RevokedMidRun,
    MissingScope,
    RateLimited,
    PartialFailure,
}

const SCENARIOS: [Scenario; 8] = [
    Scenario::Empty,
    Scenario::MultiPage,
    Scenario::DuplicateDelivery,
    Scenario::RevokedBeforeRead,
    Scenario::RevokedMidRun,
    Scenario::MissingScope,
    Scenario::RateLimited,
    Scenario::PartialFailure,
];

#[derive(Clone, Copy, Debug)]
enum Rule {
    GitHub,
    Google,
}

#[derive(Debug, sqlx::FromRow)]
struct Stored {
    status: String,
    coverage: String,
    coverage_reasons: Vec<String>,
}

struct Delivered {
    check_id: String,
    health: Option<HealthChange>,
}

fn time(seconds: i64) -> DateTime<Utc> {
    DateTime::from_timestamp(1_764_000_000 + seconds, 0).unwrap()
}

fn id(value: u64) -> NonZeroU64 {
    NonZeroU64::new(value).unwrap()
}

fn account(id: &str) -> AccountObservation {
    AccountObservation {
        user_id: id.into(),
        customer_id: "C0kit".into(),
        super_admin: true,
        suspended: false,
        archived: false,
        enrolled: true,
        enforced: true,
        primary_email: None,
        name: None,
    }
}

async fn deliver_google(
    tx: &mut Transaction<'_, Postgres>,
    workspace: &str,
    scenario: Scenario,
) -> Delivered {
    let scope = Scope::new("C0kit".into(), vec!["101".into(), "102".into()]).unwrap();
    let (observations, error) = match scenario {
        Scenario::Empty => (vec![], None),
        Scenario::MultiPage | Scenario::DuplicateDelivery => {
            (vec![account("101"), account("102")], None)
        }
        Scenario::RevokedBeforeRead => (vec![], Some(GoogleError::Authentication)),
        Scenario::RevokedMidRun => (vec![account("101")], Some(GoogleError::Authentication)),
        Scenario::MissingScope => (vec![], Some(GoogleError::ScopeDenied)),
        Scenario::RateLimited => (vec![account("101")], Some(GoogleError::RateLimited)),
        Scenario::PartialFailure => (vec![account("101")], Some(GoogleError::Unavailable)),
    };
    let result = google::result(&scope, time(0), time(5), &observations, error);
    let first = store::record(tx, workspace, &result).await.unwrap();
    if matches!(scenario, Scenario::DuplicateDelivery) {
        let again = google::result(&scope, time(0), time(5), &observations, error);
        let second = store::record(tx, workspace, &again).await.unwrap();
        assert_eq!(second, first);
    }
    Delivered {
        check_id: first,
        health: Some(google::health(error, !observations.is_empty())),
    }
}

fn review(review: u64, state: ReviewState) -> Review {
    Review {
        id: Some(id(review)),
        reviewer_id: Some(id(2)),
        reviewer_login: None,
        submitted_at: Some(time(10 + i64::try_from(review).unwrap())),
        state: Some(state),
        commit_sha: Some(CommitSha::try_from("a".repeat(40)).unwrap()),
    }
}

async fn deliver_github(
    tx: &mut Transaction<'_, Postgres>,
    workspace: &str,
    scenario: Scenario,
) -> Delivered {
    let (reviews, review_failure, dismissal_failure) = match scenario {
        Scenario::Empty => (vec![], None, None),
        // Two review pages: a comment, then the approval.
        Scenario::MultiPage | Scenario::DuplicateDelivery => (
            vec![
                review(3, ReviewState::Commented),
                review(4, ReviewState::Approved),
            ],
            None,
            None,
        ),
        Scenario::RevokedBeforeRead => (vec![], Some(GitHubError::Authentication), None),
        Scenario::RevokedMidRun => (
            vec![review(4, ReviewState::Approved)],
            Some(GitHubError::Authentication),
            None,
        ),
        Scenario::MissingScope => (
            vec![review(4, ReviewState::Approved)],
            Some(GitHubError::ScopeDenied),
            None,
        ),
        Scenario::RateLimited => (
            vec![review(4, ReviewState::Approved)],
            Some(GitHubError::RateLimited),
            None,
        ),
        Scenario::PartialFailure => (
            vec![review(4, ReviewState::Approved)],
            None,
            Some(GitHubError::PageLimit),
        ),
    };
    let capture = || Capture {
        repository_id: Some(id(77)),
        snapshot: ApprovalSnapshot {
            author_id: Some(id(1)),
            merged_at: Some(time(20)),
            head_sha: Some(CommitSha::try_from("a".repeat(40)).unwrap()),
            reviews_complete: review_failure.is_none(),
            dismissal_history_complete: dismissal_failure.is_none(),
            reviews: Some(
                reviews
                    .iter()
                    .map(|r| review(r.id.unwrap().get(), r.state.unwrap()))
                    .collect(),
            ),
            dismissals: Some(vec![]),
        },
        review_failure,
        dismissal_failure,
    };
    let repository = Repository {
        owner: "northwind",
        name: "payments",
    };
    let first = github_store::store_capture(tx, None, workspace, &repository, id(9), capture())
        .await
        .unwrap();
    if matches!(scenario, Scenario::DuplicateDelivery) {
        let second =
            github_store::store_capture(tx, None, workspace, &repository, id(9), capture())
                .await
                .unwrap();
        assert_eq!(second.check_id, first.check_id);
    }
    Delivered {
        check_id: first.check_id,
        health: None,
    }
}

/// A passing GitHub check stored through the provider's own capture store.
pub(crate) async fn github_check(tx: &mut Transaction<'_, Postgres>, workspace: &str) -> String {
    deliver_github(tx, workspace, Scenario::MultiPage)
        .await
        .check_id
}

async fn run(pool: &PgPool, rule: Rule, scenario: Scenario) {
    let workspace = access::random_token().unwrap();
    let mut tx = pool.begin().await.unwrap();
    sqlx::query("INSERT INTO workspaces (id) VALUES ($1)")
        .bind(&workspace)
        .execute(&mut *tx)
        .await
        .unwrap();
    let delivered = match rule {
        Rule::GitHub => deliver_github(&mut tx, &workspace, scenario).await,
        Rule::Google => deliver_google(&mut tx, &workspace, scenario).await,
    };
    let stored: Stored = sqlx::query_as(
        "SELECT checks.status::text AS status, record.coverage, record.coverage_reasons
         FROM checks JOIN connector_check_records record
           ON record.workspace_id = checks.workspace_id AND record.check_id = checks.id
         WHERE checks.workspace_id = $1 AND checks.id = $2",
    )
    .bind(&workspace)
    .bind(&delivered.check_id)
    .fetch_one(&mut *tx)
    .await
    .unwrap();
    let checks: i64 = sqlx::query_scalar("SELECT count(*) FROM checks WHERE workspace_id = $1")
        .bind(&workspace)
        .fetch_one(&mut *tx)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    let context = format!("{rule:?} {scenario:?} {stored:?}");
    assert_eq!(checks, 1, "{context}");
    let gap = |reason: &str| {
        assert_ne!(stored.coverage, "complete", "{context}");
        assert!(
            stored.coverage_reasons.iter().any(|r| r == reason),
            "{context}"
        );
        assert_eq!(stored.status, "insufficient_evidence", "{context}");
    };
    match scenario {
        Scenario::Empty => {
            assert_eq!(stored.coverage, "complete", "{context}");
            assert_ne!(stored.status, "passed", "{context}");
        }
        Scenario::MultiPage | Scenario::DuplicateDelivery => {
            assert_eq!(stored.coverage, "complete", "{context}");
            assert_eq!(stored.status, "passed", "{context}");
        }
        Scenario::RevokedBeforeRead => {
            gap("missing_permission");
            if let Some(health) = delivered.health {
                assert_eq!(stored.coverage, "unknown", "{context}");
                assert_eq!(health.state, HealthState::Revoked, "{context}");
            }
        }
        Scenario::RevokedMidRun => {
            assert_eq!(stored.coverage, "partial", "{context}");
            gap("missing_permission");
            if let Some(health) = delivered.health {
                assert_eq!(health.state, HealthState::Degraded, "{context}");
            }
        }
        Scenario::MissingScope => gap("missing_permission"),
        Scenario::RateLimited => gap("rate_limit"),
        Scenario::PartialFailure => {
            assert_eq!(stored.coverage, "partial", "{context}");
            assert_eq!(stored.status, "insufficient_evidence", "{context}");
        }
    }
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn github_and_google_rules_pass_the_fake_provider_kit() {
    let pool = PgPool::connect(
        &std::env::var("OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL").unwrap(),
    )
    .await
    .unwrap();
    open_compliance_migrations::MIGRATOR
        .run(&pool)
        .await
        .unwrap();
    for rule in [Rule::GitHub, Rule::Google] {
        for scenario in SCENARIOS {
            run(&pool, rule, scenario).await;
        }
    }
}
