//! Scheduled collection catching up against a synthetic GitHub source.

use std::{
    num::NonZeroU64,
    path::Path,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
    },
};

use axum::{
    Router,
    body::Body,
    extract::{Path as UrlPath, State as Fixture},
    http::{Request, header},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use chrono::TimeDelta;
use serde_json::{Value, json};
use sqlx::PgPool;
use tokio::{net::TcpListener, task::JoinHandle};
use tower::ServiceExt;
use url::Url;

use super::*;
use crate::{
    access::{AccessPolicy, OidcSessionPolicy, Role},
    github_transport::{
        AppCredentials, GitHubTransport,
        fake_listing::{self, ListingRequest},
    },
};

const ORIGIN: &str = "http://127.0.0.1:3000";
const HEAD: &str = "abcdef0123abcdef0123abcdef0123abcdef0123";
const REPOSITORY_ID: u64 = 987;
const INSTALLATION_ID: u64 = 2;
/// The wait the synthetic source asks for when it rate limits a request.
const RATE_LIMIT_WAIT_SECONDS: u64 = 60;
/// One listing page per second, about the GraphQL page time measured on GitHub.
const PAGE_TIME: Duration = Duration::from_secs(1);

#[derive(Clone)]
struct Synthetic {
    merged: Arc<Vec<DateTime<Utc>>>,
    /// Last updates of closed pull requests that never merged, numbered after the merged ones.
    unmerged: Arc<Vec<DateTime<Utc>>>,
    /// Highest listing page served.
    deepest_page: Arc<AtomicUsize>,
    listing_requests: Arc<AtomicUsize>,
    /// Whether each listing page takes [`PAGE_TIME`] to answer.
    slow_pages: Arc<AtomicBool>,
    down: Arc<AtomicBool>,
    /// Pull request whose next detail read is refused with a rate limit; zero for none.
    rate_limit_pull: Arc<AtomicU64>,
}

fn timestamp(value: DateTime<Utc>) -> String {
    value.to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
}

impl Synthetic {
    fn merged_at(&self, number: u64) -> Option<DateTime<Utc>> {
        let index = usize::try_from(number).ok()?.checked_sub(1)?;
        self.merged.get(index).copied()
    }

    fn router(self) -> Router {
        Router::new()
            .route(
                "/app/installations/{installation}/access_tokens",
                post(|| async {
                    (
                        StatusCode::CREATED,
                        Json(json!({"token": "synthetic-installation-token"})),
                    )
                }),
            )
            .route(
                "/installation/repositories",
                get(|Fixture(source): Fixture<Synthetic>| async move {
                    if source.down.load(Ordering::Relaxed) {
                        return StatusCode::SERVICE_UNAVAILABLE.into_response();
                    }
                    Json(json!({"total_count": 1, "repositories": [
                        {"id": REPOSITORY_ID, "full_name": "example/app"}
                    ]}))
                    .into_response()
                }),
            )
            .route("/graphql", post(listing))
            .route("/repos/example/app/pulls/{number}", get(detail))
            .route(
                "/repos/example/app/pulls/{number}/reviews",
                get(|| async {
                    Json(json!([{
                        "id": 5, "commit_id": HEAD, "user": {"id": 2},
                        "submitted_at": "2026-01-01T00:00:00Z", "state": "APPROVED"
                    }]))
                }),
            )
            .route(
                "/repos/example/app/issues/{number}/events",
                get(|| async { Json(json!([])) }),
            )
            .with_state(self)
    }
}

async fn listing(
    Fixture(source): Fixture<Synthetic>,
    Json(request): Json<ListingRequest>,
) -> Response {
    let page = request.page();
    source.deepest_page.fetch_max(page, Ordering::Relaxed);
    source.listing_requests.fetch_add(1, Ordering::Relaxed);
    if source.slow_pages.load(Ordering::Relaxed) {
        tokio::time::sleep(PAGE_TIME).await;
    }
    let merged_count = source.merged.len() as u64;
    let mut pulls: Vec<(u64, DateTime<Utc>, Option<DateTime<Utc>>)> = (1..=merged_count)
        .filter_map(|number| {
            source
                .merged_at(number)
                .map(|merged| (number, merged + TimeDelta::minutes(1), Some(merged)))
        })
        .chain(
            source
                .unmerged
                .iter()
                .zip(merged_count + 1..)
                .map(|(updated, number)| (number, *updated, None)),
        )
        .collect();
    pulls.sort_by(|left, right| right.1.cmp(&left.1).then(right.0.cmp(&left.0)));
    let rows: Vec<Value> = pulls
        .iter()
        .skip((page - 1) * 100)
        .take(100)
        .map(|(number, updated, merged)| {
            fake_listing::pull(
                1_000 + number,
                *number,
                (REPOSITORY_ID, "example/app"),
                &timestamp(*updated),
                merged.map(timestamp).as_deref(),
            )
        })
        .collect();
    Json(fake_listing::page(page, rows, pulls.len() > page * 100)).into_response()
}

async fn detail(Fixture(source): Fixture<Synthetic>, UrlPath(number): UrlPath<u64>) -> Response {
    if source
        .rate_limit_pull
        .compare_exchange(number, 0, Ordering::Relaxed, Ordering::Relaxed)
        .is_ok()
    {
        return (
            StatusCode::TOO_MANY_REQUESTS,
            [(header::RETRY_AFTER, RATE_LIMIT_WAIT_SECONDS.to_string())],
        )
            .into_response();
    }
    let Some(merged) = source.merged_at(number) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    Json(json!({
        "id": 1_000 + number, "number": number,
        "base": {"repo": {"id": REPOSITORY_ID, "full_name": "example/app"}},
        "head": {"sha": HEAD}, "user": {"id": 1},
        "merged": true, "merged_at": timestamp(merged),
    }))
    .into_response()
}

fn fixture_scope() -> Scope {
    Scope {
        installation_id: NonZeroU64::new(INSTALLATION_ID).unwrap(),
        repository_id: NonZeroU64::new(REPOSITORY_ID).unwrap(),
    }
}

struct Harness {
    pool: PgPool,
    state: AppState,
    workspace: String,
    server: JoinHandle<()>,
}

/// The current time on whole seconds, as GitHub reports it.
fn now() -> DateTime<Utc> {
    DateTime::from_timestamp(Utc::now().timestamp(), 0).unwrap()
}

async fn harness(merged: Vec<DateTime<Utc>>) -> Harness {
    harness_with_unmerged(merged, Vec::new()).await
}

async fn harness_with_unmerged(
    merged: Vec<DateTime<Utc>>,
    unmerged: Vec<DateTime<Utc>>,
) -> Harness {
    let pool = crate::test_support::connect_and_migrate_env(
        "OPEN_COMPLIANCE_COLLECTION_POLICY_TEST_DATABASE_URL",
    )
    .await;
    let generation = crate::oidc_store::activate_policy(&pool, Some(&[0x4a; 32]), false)
        .await
        .unwrap()
        .unwrap();
    let mut access = AccessPolicy::new(ORIGIN, false, false).unwrap();
    access.oidc = Some(OidcSessionPolicy {
        issuer: "https://issuer.example.invalid".into(),
        acr: "fixture-mfa".into(),
        generation,
    });
    let source = Synthetic {
        merged: Arc::new(merged),
        unmerged: Arc::new(unmerged),
        deepest_page: Arc::new(AtomicUsize::new(0)),
        listing_requests: Arc::new(AtomicUsize::new(0)),
        slow_pages: Arc::new(AtomicBool::new(false)),
        down: Arc::new(AtomicBool::new(false)),
        rate_limit_pull: Arc::new(AtomicU64::new(0)),
    };
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let api = Url::parse(&format!("http://{}/", listener.local_addr().unwrap())).unwrap();
    let router = source.clone().router();
    let server = tokio::spawn(async move {
        axum::serve(listener, router).await.unwrap();
    });
    let workspace = access::random_token().unwrap();
    sqlx::query("INSERT INTO workspaces (id) VALUES ($1)")
        .bind(&workspace)
        .execute(&pool)
        .await
        .unwrap();
    let connection = Connection::fixture(
        workspace.clone(),
        AppCredentials::new(
            NonZeroU64::MIN,
            NonZeroU64::new(INSTALLATION_ID).unwrap(),
            crate::test_support::rsa_private_key_pem(),
        )
        .unwrap(),
        GitHubTransport::with_api(api).unwrap(),
    );
    let state = AppState {
        pool: pool.clone(),
        evidence_store: None,
        access,
        oidc: None,
        github: Some(Arc::new(connection)),
    };
    let mut tx = pool.begin().await.unwrap();
    schedules::configure(
        &mut tx,
        &workspace,
        Some(Scope {
            installation_id: NonZeroU64::new(INSTALLATION_ID).unwrap(),
            repository_id: NonZeroU64::new(REPOSITORY_ID).unwrap(),
        }),
        24,
        true,
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();
    Harness {
        pool,
        state,
        workspace,
        server,
    }
}

impl Harness {
    async fn place(&self, start: DateTime<Utc>, next_due: DateTime<Utc>) {
        sqlx::query(
            "UPDATE github_check_schedules SET start_at = $2, next_due_at = $3, lease_expires_at = NULL
             WHERE workspace_id = $1",
        )
        .bind(&self.workspace)
        .bind(start)
        .bind(next_due)
        .execute(&self.pool)
        .await
        .unwrap();
    }

    async fn checkpoint(&self) -> Option<DateTime<Utc>> {
        windows::checkpoint(
            &self.pool,
            &self.workspace,
            NonZeroU64::new(INSTALLATION_ID).unwrap(),
            NonZeroU64::new(REPOSITORY_ID).unwrap(),
        )
        .await
        .unwrap()
    }

    async fn captures(&self) -> i64 {
        sqlx::query_scalar(
            "SELECT count(DISTINCT record->>'pullRequest') FROM github_change_captures
             WHERE workspace_id = $1",
        )
        .bind(&self.workspace)
        .fetch_one(&self.pool)
        .await
        .unwrap()
    }

    async fn history(&self) -> schedules::ScheduleHistory {
        let mut tx = self.pool.begin().await.unwrap();
        let history = schedules::read(&mut tx, &self.workspace, None)
            .await
            .unwrap();
        tx.commit().await.unwrap();
        history
    }
}

fn settings() -> CatchUpSettings {
    CatchUpSettings {
        // The synthetic source asks for a 60-second wait; the run hands it to the schedule.
        backoff_max: Duration::ZERO,
        incomplete_runs_alert: 3,
        ..super::settings().unwrap()
    }
}

/// `count` merges spread evenly from `start`, `spacing` apart.
fn merges(start: DateTime<Utc>, count: i64, spacing: TimeDelta) -> Vec<DateTime<Utc>> {
    (1..=count)
        .map(|index| start + spacing * i32::try_from(index).unwrap())
        .collect()
}

async fn oidc_session(test: &Harness, member: &str, role: Role, check: Option<&str>) -> String {
    let policy = test.state.access.oidc.as_ref().unwrap();
    let mut tx = test.pool.begin().await.unwrap();
    access::grant(&mut tx, &test.workspace, member, role, check)
        .await
        .unwrap();
    crate::oidc_store::link(&mut tx, &test.workspace, member, &policy.issuer, member)
        .await
        .unwrap();
    let token = access::random_token().unwrap();
    let digest = access::digest_token(&token).unwrap();
    sqlx::query(
        "INSERT INTO sessions (digest, workspace_id, member_id, authentication_method, identity_issuer,
                               identity_subject, identity_acr, oidc_generation)
         VALUES ($1, $2, $3, 'oidc', $4, $3, $5, $6)",
    )
    .bind(digest.as_slice())
    .bind(&test.workspace)
    .bind(member)
    .bind(&policy.issuer)
    .bind(&policy.acr)
    .bind(policy.generation)
    .execute(&mut *tx)
    .await
    .unwrap();
    tx.commit().await.unwrap();
    test.state.access.cookie(&token, 3600)[0]
        .1
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_owned()
}

#[tokio::test]
#[ignore = "requires openssl and OPEN_COMPLIANCE_COLLECTION_POLICY_TEST_DATABASE_URL for a disposable PostgreSQL DB"]
async fn a_window_too_large_at_the_smallest_size_stays_incomplete_and_only_an_operator_backfills() {
    let start = now() - TimeDelta::days(2);
    let due = start + TimeDelta::hours(24);
    let crowded = start + TimeDelta::hours(5);
    let mut merged = merges(start, 60, TimeDelta::minutes(4));
    merged.extend([crowded; 51]);
    let test = harness(merged).await;
    test.place(start, due).await;

    // Run now splits a window over the pull request limit where GitHub says it fits and records
    // each part, so the checkpoint advances through contiguous windows.
    let router = crate::app(test.state.clone(), Path::new("unused"));
    let operator = oidc_session(&test, "operator", Role::Operator, None).await;
    let run_now = json!({
        "workspaceId": test.workspace, "from": timestamp(start), "until": timestamp(crowded),
    });
    let response = router
        .clone()
        .oneshot(
            Request::post("/api/connectors/github/window")
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::ORIGIN, ORIGIN)
                .header(header::COOKIE, operator)
                .body(Body::from(run_now.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let result: Value = serde_json::from_slice(
        &axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(
        (&result["status"], &result["captured"]),
        (&json!("complete"), &json!(60))
    );
    assert_eq!(test.checkpoint().await, Some(crowded));
    let parts: Vec<(DateTime<Utc>, DateTime<Utc>, i64)> = sqlx::query_as(
        "SELECT window_from, window_until, captured FROM github_collection_runs
         WHERE workspace_id = $1 AND failure IS NULL ORDER BY id",
    )
    .bind(&test.workspace)
    .fetch_all(&test.pool)
    .await
    .unwrap();
    assert!(parts.len() > 1, "{parts:?}");
    assert_eq!(parts[0].0, start);
    assert_eq!(parts.last().unwrap().1, crowded);
    assert!(parts.windows(2).all(|pair| pair[0].1 == pair[1].0));
    assert_eq!(parts.iter().map(|part| part.2).sum::<i64>(), 60);

    assert!(run_once(&test.state, &settings()).await.unwrap());
    let history = test.history().await;
    let run = &history.runs[0];
    assert!(!run.complete);
    assert_eq!(run.result, Outcome::InsufficientEvidence);
    assert_eq!(run.reason.as_deref(), Some("source_window_limit"));
    // The run starts at the checkpoint Run now reached; the crowded second cannot split further.
    let reached = test.checkpoint().await.unwrap();
    assert!(reached <= crowded && crowded - reached < TimeDelta::seconds(2));
    assert_eq!(test.captures().await, 60);
    assert_eq!(
        history.coverage.unwrap().last_incomplete_reason.as_deref(),
        Some("source_window_limit")
    );

    let check = "reviewer-grant-check";
    sqlx::query(
        "INSERT INTO checks (workspace_id, id, title, description, repository, checked_at, status, rule)
         VALUES ($1, $2, 'Change approval', 'Synthetic', 'example/app', statement_timestamp(), 'passed', 'Synthetic')",
    )
    .bind(&test.workspace)
    .bind(check)
    .execute(&test.pool)
    .await
    .unwrap();
    let reviewer = oidc_session(&test, "reviewer", Role::Reviewer, Some(check)).await;
    let backfill = json!({
        "workspaceId": test.workspace, "memberId": "reviewer", "backfillRunId": run.id,
        "from": timestamp(crowded), "until": timestamp(crowded + TimeDelta::minutes(1)),
    });
    let response = router
        .oneshot(
            Request::post("/api/connectors/github/window")
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::ORIGIN, ORIGIN)
                .header(header::COOKIE, reviewer)
                .body(Body::from(backfill.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    assert_eq!(test.checkpoint().await, Some(reached));
    test.server.abort();
}

#[tokio::test]
#[ignore = "requires openssl and OPEN_COMPLIANCE_COLLECTION_POLICY_TEST_DATABASE_URL for a disposable PostgreSQL DB"]
async fn a_worker_whose_claim_moved_on_records_nothing_and_run_again_collects_the_rest() {
    let start = now() - TimeDelta::days(2);
    let due = start + TimeDelta::hours(24);
    let test = harness(merges(start, 10, TimeDelta::hours(1))).await;
    test.place(start, due).await;
    let connection = crate::github_routes::connection(&test.state).unwrap();
    let generation = Some(test.state.access.oidc.as_ref().unwrap().generation);
    let claim = || async {
        let mut tx = test.pool.begin().await.unwrap();
        let job = schedules::claim(
            &mut tx,
            &test.workspace,
            NonZeroU64::new(INSTALLATION_ID).unwrap(),
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
        job
    };
    let stale = claim().await.unwrap();
    assert!(claim().await.is_none(), "a leased run is not claimed twice");
    sqlx::query(
        "UPDATE github_check_schedules SET lease_expires_at = statement_timestamp() - interval '1 hour'
         WHERE workspace_id = $1",
    )
    .bind(&test.workspace)
    .execute(&test.pool)
    .await
    .unwrap();
    let current = claim().await.unwrap();
    assert!(current.fence > stale.fence);

    // The job selects the configured repository at upgrade before it collects any window.
    let scope = fixture_scope();
    let mut database = test.pool.acquire().await.unwrap();
    crate::github_repositories::select_at_upgrade(
        &mut database,
        &test.workspace,
        scope.installation_id,
        scope.repository_id,
        "example/app",
        None,
    )
    .await
    .unwrap();
    drop(database);

    let middle = start + TimeDelta::hours(12);
    let mut late = ScheduledWindows {
        state: &test.state,
        connection,
        job: &stale,
        scope: fixture_scope(),
        generation,
        check_ids: Vec::new(),
        results: Vec::new(),
    };
    assert!(matches!(
        late.collect(start, middle).await.unwrap(),
        Step::ClaimLost
    ));
    assert_eq!(test.checkpoint().await, None);
    let mut owner = ScheduledWindows {
        state: &test.state,
        connection,
        job: &current,
        scope: fixture_scope(),
        generation,
        check_ids: Vec::new(),
        results: Vec::new(),
    };
    assert!(matches!(
        owner.collect(start, middle).await.unwrap(),
        Step::Recorded { complete: true, .. }
    ));
    assert_eq!(test.checkpoint().await, Some(middle));
    assert!(matches!(
        late.collect(middle, due).await.unwrap(),
        Step::ClaimLost
    ));
    assert_eq!(test.checkpoint().await, Some(middle));

    // While that worker holds the run, Run again starts no second one. With the schedule off it reads
    // the pull requests merged since the checkpoint, as a run of its own, and plans no further one.
    let router = crate::app(test.state.clone(), Path::new("unused"));
    let operator = oidc_session(&test, "operator", Role::Operator, None).await;
    let run_again = || async {
        let body = json!({"workspaceId": test.workspace, "memberId": "operator"});
        let response = router
            .clone()
            .oneshot(
                Request::post("/api/connectors/github/tests/run")
                    .header(header::CONTENT_TYPE, "application/json")
                    .header(header::ORIGIN, ORIGIN)
                    .header(header::COOKIE, &operator)
                    .body(Body::from(body.to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        test.history().await
    };
    assert!(run_again().await.running);
    assert_eq!(test.checkpoint().await, Some(middle));

    let mut tx = test.pool.begin().await.unwrap();
    schedules::configure(&mut tx, &test.workspace, None, 24, false)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    let mut history = run_again().await;
    for _ in 0..100 {
        if !history.running {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
        history = test.history().await;
    }
    assert_eq!(history.runs.len(), 1);
    assert!(history.runs[0].complete);
    assert_eq!(history.runs[0].window_from, middle);
    assert_eq!(test.captures().await, 10);
    assert!(test.checkpoint().await > Some(due));
    assert!(!run_once(&test.state, &settings()).await.unwrap());

    // A job reads the waiting emergency changes again. One GitHub no longer has stays on the list
    // and does not keep the next from being settled.
    sqlx::query(
        "INSERT INTO github_open_emergency_changes
             (workspace_id, repository_id, pull_request, check_id, merged_at, judged_at)
         SELECT $1, $2::text::numeric, number, 'waiting', $3, $3 + number * interval '-1 second'
         FROM unnest(ARRAY[3, 99]) AS number",
    )
    .bind(&test.workspace)
    .bind(REPOSITORY_ID.to_string())
    .bind(start)
    .execute(&test.pool)
    .await
    .unwrap();
    let mut tx = test.pool.begin().await.unwrap();
    schedules::configure(&mut tx, &test.workspace, Some(fixture_scope()), 24, true)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    test.place(start, now()).await;
    assert!(run_once(&test.state, &settings()).await.unwrap());
    assert!(!test.history().await.runs[0].complete);
    let waiting: Vec<(String, bool)> = sqlx::query_as(
        "SELECT pull_request::text, judged_at > merged_at FROM github_open_emergency_changes
         WHERE workspace_id = $1",
    )
    .bind(&test.workspace)
    .fetch_all(&test.pool)
    .await
    .unwrap();
    assert_eq!(waiting, [("99".to_owned(), true)]);
    test.server.abort();
}
