//! Scheduled collection catching up against a synthetic GitHub source.

use std::{
    num::NonZeroU64,
    path::Path,
    process::Command,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
    },
};

use axum::{
    Router,
    body::{Body, to_bytes},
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
    collection_catch_up::{CoverageState, RUN_BUDGET_REACHED},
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
/// Closed pull requests updated after the window: more than twenty full listing pages.
const UPDATED_AFTER_THE_WINDOW: i64 = 2_050;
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
    source: Synthetic,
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
    let pool = PgPool::connect(
        &std::env::var("OPEN_COMPLIANCE_COLLECTION_POLICY_TEST_DATABASE_URL").unwrap(),
    )
    .await
    .unwrap();
    open_compliance_migrations::MIGRATOR
        .run(&pool)
        .await
        .unwrap();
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
    let key = Command::new("openssl")
        .args([
            "genpkey",
            "-algorithm",
            "RSA",
            "-pkeyopt",
            "rsa_keygen_bits:2048",
        ])
        .output()
        .unwrap();
    assert!(key.status.success());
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
            &key.stdout,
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
        source,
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

    async fn stored_captures(&self) -> i64 {
        sqlx::query_scalar("SELECT count(*) FROM github_change_captures WHERE workspace_id = $1")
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

    async fn next_due(&self) -> DateTime<Utc> {
        sqlx::query_scalar("SELECT next_due_at FROM github_check_schedules WHERE workspace_id = $1")
            .bind(&self.workspace)
            .fetch_one(&self.pool)
            .await
            .unwrap()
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

#[tokio::test]
#[ignore = "requires openssl and OPEN_COMPLIANCE_COLLECTION_POLICY_TEST_DATABASE_URL for a disposable PostgreSQL DB"]
async fn a_busy_interval_of_180_pull_requests_ends_complete_without_operator_action() {
    // The slot fell due an hour ago; its next regular run is 23 hours away.
    let start = now() - TimeDelta::hours(25);
    let due = start + TimeDelta::hours(24);
    let test = harness(merges(start, 180, TimeDelta::minutes(7))).await;
    test.place(start, due).await;

    let settings = settings();
    let (first, second) = tokio::join!(
        run_once(&test.state, &settings),
        run_once(&test.state, &settings)
    );
    assert_ne!(first.unwrap(), second.unwrap());

    assert_eq!(test.checkpoint().await, Some(due));
    assert_eq!(test.captures().await, 180);
    let history = test.history().await;
    assert_eq!(history.runs.len(), 1);
    let run = &history.runs[0];
    assert!(run.complete);
    assert_eq!(run.result, Outcome::Passed);
    assert_eq!(run.window_from, start);
    assert_eq!(run.check_ids.len(), 180);
    let coverage = history.coverage.unwrap();
    assert_eq!(coverage.state, CoverageState::Current);
    assert_eq!(coverage.incomplete_runs, 0);

    let windows: Vec<(DateTime<Utc>, DateTime<Utc>)> = sqlx::query_as(
        "SELECT window_from, window_until FROM github_collection_runs
         WHERE workspace_id = $1 AND failure IS NULL ORDER BY window_from",
    )
    .bind(&test.workspace)
    .fetch_all(&test.pool)
    .await
    .unwrap();
    assert!(windows.len() > 1, "a window over the limit is split");
    assert_eq!(windows.first().unwrap().0, start);
    assert_eq!(windows.last().unwrap().1, due);
    assert!(windows.windows(2).all(|pair| pair[0].1 == pair[1].0));
    test.server.abort();
}

/// Closed pull requests last updated one second apart from `after` on.
fn updated_after(after: DateTime<Utc>) -> Vec<DateTime<Utc>> {
    (1..=UPDATED_AFTER_THE_WINDOW)
        .map(|second| after + TimeDelta::seconds(second))
        .collect()
}

#[tokio::test]
#[ignore = "requires openssl and OPEN_COMPLIANCE_COLLECTION_POLICY_TEST_DATABASE_URL for a disposable PostgreSQL DB"]
async fn a_run_reaches_its_checkpoint_behind_more_than_2000_later_updated_pull_requests() {
    // The slot fell due an hour ago; its next regular run is 23 hours away.
    let start = now() - TimeDelta::hours(25);
    let due = start + TimeDelta::hours(24);
    let test = harness_with_unmerged(
        merges(start, 60, TimeDelta::minutes(20)),
        updated_after(due),
    )
    .await;
    test.place(start, due).await;

    assert!(run_once(&test.state, &settings()).await.unwrap());
    let history = test.history().await;
    assert_eq!(history.runs.len(), 1);
    let run = &history.runs[0];
    assert_eq!((run.complete, run.reason.as_deref()), (true, None));
    assert_eq!(run.result, Outcome::Passed);
    assert_eq!(test.checkpoint().await, Some(due));
    assert_eq!(test.captures().await, 60);
    assert!(test.source.deepest_page.load(Ordering::Relaxed) > 20);
    assert_eq!(run.window_from, start);
    let coverage = history.coverage.unwrap();
    assert_eq!(coverage.state, CoverageState::Current);
    assert_eq!(coverage.incomplete_runs, 0);

    let windows: Vec<(DateTime<Utc>, DateTime<Utc>, bool)> = sqlx::query_as(
        "SELECT window_from, window_until, failure IS NULL FROM github_collection_runs
         WHERE workspace_id = $1 ORDER BY window_from",
    )
    .bind(&test.workspace)
    .fetch_all(&test.pool)
    .await
    .unwrap();
    assert!(windows.len() > 1, "a window over the limit is split");
    assert!(windows.iter().all(|(_, _, complete)| *complete));
    assert_eq!(windows.first().unwrap().0, start);
    assert_eq!(windows.last().unwrap().1, due);
    assert!(windows.windows(2).all(|pair| pair[0].1 == pair[1].0));
    test.server.abort();
}

#[tokio::test]
#[ignore = "requires openssl and OPEN_COMPLIANCE_COLLECTION_POLICY_TEST_DATABASE_URL for a disposable PostgreSQL DB"]
async fn a_busy_slot_behind_later_updates_records_a_part_per_three_listings_at_github_page_times() {
    // 400 merges 216 seconds apart need three halvings before a part holds 50. Halving
    // listed every page once per halving, so at one page per second no part fit the run.
    let start = now() - TimeDelta::hours(25);
    let due = start + TimeDelta::hours(24);
    let spacing = TimeDelta::seconds(216);
    let test = harness_with_unmerged(merges(start, 400, spacing), updated_after(due)).await;
    test.source.slow_pages.store(true, Ordering::Relaxed);
    test.place(start, due).await;

    assert!(run_once(&test.state, &settings()).await.unwrap());
    let history = test.history().await;
    let run = &history.runs[0];
    assert_eq!(
        (run.complete, run.reason.as_deref()),
        (false, Some(RUN_BUDGET_REACHED))
    );
    // The part ends at the 51st merge; the next poll continues from it.
    let part_end = start + spacing * 51;
    assert_eq!(test.checkpoint().await, Some(part_end));
    assert_eq!(test.captures().await, 50);
    let windows: Vec<(DateTime<Utc>, DateTime<Utc>, bool)> = sqlx::query_as(
        "SELECT window_from, window_until, failure IS NULL FROM github_collection_runs
         WHERE workspace_id = $1 ORDER BY window_from",
    )
    .bind(&test.workspace)
    .fetch_all(&test.pool)
    .await
    .unwrap();
    assert_eq!(windows, vec![(start, part_end, true)]);
    // One refused listing, then the part's own listing and its confirmation.
    let pages = test.source.deepest_page.load(Ordering::Relaxed);
    assert!(pages > 20);
    assert_eq!(
        test.source.listing_requests.load(Ordering::Relaxed),
        3 * pages
    );
    assert!(test.next_due().await <= Utc::now());
    test.server.abort();
}

#[tokio::test]
#[ignore = "requires openssl and OPEN_COMPLIANCE_COLLECTION_POLICY_TEST_DATABASE_URL for a disposable PostgreSQL DB"]
async fn a_five_day_outage_catches_up_within_one_interval_and_coverage_returns_to_current() {
    let start = now() - TimeDelta::days(7);
    let test = harness(merges(start, 59, TimeDelta::minutes(168))).await;
    test.place(start, start + TimeDelta::days(1)).await;
    let settings = settings();

    test.source.down.store(true, Ordering::Relaxed);
    let mut behind_since = Vec::new();
    for _ in 0..5 {
        assert!(run_once(&test.state, &settings).await.unwrap());
        let coverage = test.history().await.coverage.unwrap();
        assert_eq!(coverage.state, CoverageState::Behind);
        behind_since.push((coverage.behind_since, coverage.as_of));
    }
    // The source stays unavailable: coverage keeps its start while the clock moves on.
    assert!(behind_since.iter().all(|(since, _)| *since == start));
    assert!(behind_since.windows(2).all(|pair| pair[0].1 <= pair[1].1));
    let history = test.history().await;
    assert_eq!(history.runs.len(), 5);
    assert!(history.runs.iter().all(|run| !run.complete
        && run.result == Outcome::InsufficientEvidence
        && run.reason.as_deref() == Some("source_unavailable")));
    let coverage = history.coverage.unwrap();
    assert_eq!(coverage.covered_through, None);
    assert_eq!(coverage.incomplete_runs, 5);
    assert_eq!(
        coverage.last_incomplete_reason.as_deref(),
        Some("source_unavailable")
    );
    let alerts: Vec<(i32, i64)> = sqlx::query_as(
        "SELECT incomplete_runs, run_id FROM collection_alerts
         WHERE workspace_id = $1 AND source = 'github' AND kind = 'consecutive_incomplete_runs'",
    )
    .bind(&test.workspace)
    .fetch_all(&test.pool)
    .await
    .unwrap();
    assert_eq!(alerts.len(), 1, "one alert per streak");
    assert_eq!(alerts[0].0, 3);

    test.source.down.store(false, Ordering::Relaxed);
    for _ in 0..4 {
        if !run_once(&test.state, &settings).await.unwrap() {
            break;
        }
    }
    let history = test.history().await;
    let coverage = history.coverage.unwrap();
    assert_eq!(coverage.state, CoverageState::Current);
    assert_eq!(coverage.incomplete_runs, 0);
    assert!(coverage.covered_through.unwrap() >= coverage.as_of - TimeDelta::hours(24));
    assert!(test.next_due().await > coverage.as_of);
    assert_eq!(test.captures().await, 59);
    assert!(history.runs[0].complete);
    test.server.abort();
}

#[tokio::test]
#[ignore = "requires openssl and OPEN_COMPLIANCE_COLLECTION_POLICY_TEST_DATABASE_URL for a disposable PostgreSQL DB"]
async fn a_sixty_second_rate_limit_resumes_after_the_wait_without_duplicate_captures() {
    // The slot fell due an hour ago; its next regular run is 23 hours away.
    let start = now() - TimeDelta::hours(25);
    let due = start + TimeDelta::hours(24);
    let test = harness(merges(start, 180, TimeDelta::minutes(7))).await;
    test.place(start, due).await;
    // The first part holds pull requests 1 to 50; the second part is rate limited.
    test.source.rate_limit_pull.store(60, Ordering::Relaxed);
    let settings = settings();

    assert!(run_once(&test.state, &settings).await.unwrap());
    let history = test.history().await;
    let limited = &history.runs[0];
    assert!(!limited.complete);
    assert_eq!(limited.reason.as_deref(), Some("source_rate_limited"));
    let resume = test.next_due().await;
    assert!(
        resume < due + TimeDelta::hours(24),
        "the wait does not cost an interval"
    );
    assert!(resume <= Utc::now() + TimeDelta::seconds(RATE_LIMIT_WAIT_SECONDS as i64));
    assert!(test.checkpoint().await.unwrap() > start);
    let partial = test.stored_captures().await;
    assert!(partial > 0 && partial < 180);
    assert_eq!(
        history.coverage.unwrap().last_incomplete_reason.as_deref(),
        Some("source_rate_limited")
    );

    // The wait has passed: the next poll picks the run up again.
    let resumed = now() - TimeDelta::seconds(1);
    test.place(start, resumed).await;
    assert!(run_once(&test.state, &settings).await.unwrap());
    assert_eq!(test.checkpoint().await, Some(resumed));
    assert_eq!(test.stored_captures().await, 180);
    assert_eq!(test.captures().await, 180);
    let history = test.history().await;
    assert!(history.runs[0].complete);
    let linked: Vec<(i64, i64)> = sqlx::query_as(
        "SELECT count(*), count(DISTINCT check_id) FROM github_scheduled_check_run_checks
         WHERE workspace_id = $1 GROUP BY run_id",
    )
    .bind(&test.workspace)
    .fetch_all(&test.pool)
    .await
    .unwrap();
    assert!(linked.iter().all(|(links, distinct)| links == distinct));
    let remediations: i64 =
        sqlx::query_scalar("SELECT count(*) FROM github_remediations WHERE workspace_id = $1")
            .bind(&test.workspace)
            .fetch_one(&test.pool)
            .await
            .unwrap();
    assert_eq!(remediations, 0);
    test.server.abort();
}

#[tokio::test]
#[ignore = "requires openssl and OPEN_COMPLIANCE_COLLECTION_POLICY_TEST_DATABASE_URL for a disposable PostgreSQL DB"]
async fn a_rate_limit_while_behind_is_not_retried_before_the_wait_passes() {
    // The slot is six days behind: one regular interval later is still in the past.
    let start = now() - TimeDelta::days(7);
    let test = harness(merges(start, 59, TimeDelta::minutes(168))).await;
    test.place(start, start + TimeDelta::days(1)).await;
    test.source.rate_limit_pull.store(1, Ordering::Relaxed);
    let settings = settings();
    let before: DateTime<Utc> = sqlx::query_scalar("SELECT statement_timestamp()")
        .fetch_one(&test.pool)
        .await
        .unwrap();

    assert!(run_once(&test.state, &settings).await.unwrap());
    let history = test.history().await;
    assert!(!history.runs[0].complete);
    assert_eq!(
        history.runs[0].reason.as_deref(),
        Some("source_rate_limited")
    );
    let wait = TimeDelta::seconds(i64::try_from(RATE_LIMIT_WAIT_SECONDS).unwrap());
    assert!(test.next_due().await >= before + wait);
    assert!(!run_once(&test.state, &settings).await.unwrap());
    assert_eq!(test.history().await.runs.len(), 1);
    test.server.abort();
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
    let test = harness(vec![crowded; 51]).await;
    test.place(start, due).await;

    assert!(run_once(&test.state, &settings()).await.unwrap());
    let history = test.history().await;
    let run = &history.runs[0];
    assert!(!run.complete);
    assert_eq!(run.result, Outcome::InsufficientEvidence);
    assert_eq!(run.reason.as_deref(), Some("source_window_limit"));
    // Every split before the crowded second completed; the one holding it cannot split further.
    let reached = test.checkpoint().await.unwrap();
    assert!(reached <= crowded && crowded - reached < TimeDelta::seconds(2));
    assert_eq!(test.captures().await, 0);
    assert_eq!(
        history.coverage.unwrap().last_incomplete_reason.as_deref(),
        Some("source_window_limit")
    );

    let router = crate::app(test.state.clone(), Path::new("unused"));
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
async fn an_operator_backfill_completes_behind_more_than_2000_later_updated_pull_requests() {
    let start = now() - TimeDelta::days(2);
    let until = start + TimeDelta::hours(24);
    let test =
        harness_with_unmerged(merges(start, 10, TimeDelta::hours(1)), updated_after(until)).await;
    let operator = oidc_session(&test, "operator", Role::Operator, None).await;
    let router = crate::app(test.state.clone(), Path::new("unused"));
    let backfill = json!({
        "workspaceId": test.workspace, "memberId": "operator",
        "from": timestamp(start), "until": timestamp(until),
    });
    let response = router
        .oneshot(
            Request::post("/api/connectors/github/window")
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::ORIGIN, ORIGIN)
                .header(header::COOKIE, operator)
                .body(Body::from(backfill.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let body: Value =
        serde_json::from_slice(&to_bytes(response.into_body(), 4096).await.unwrap()).unwrap();
    assert_eq!(
        (&body["status"], &body["reason"]),
        (&json!("complete"), &Value::Null)
    );
    assert_eq!(body["captured"], 10);
    assert_eq!(test.checkpoint().await, Some(until));
    assert_eq!(test.captures().await, 10);
    assert!(test.source.deepest_page.load(Ordering::Relaxed) > 20);
    test.server.abort();
}

#[tokio::test]
#[ignore = "requires openssl and OPEN_COMPLIANCE_COLLECTION_POLICY_TEST_DATABASE_URL for a disposable PostgreSQL DB"]
async fn a_worker_whose_claim_moved_on_cannot_record_a_split_window() {
    let start = now() - TimeDelta::days(2);
    let due = start + TimeDelta::hours(24);
    let test = harness(merges(start, 10, TimeDelta::hours(1))).await;
    test.place(start, due).await;
    let connection = crate::github_routes::connection(&test.state).unwrap();
    let generation = test.state.access.oidc.as_ref().unwrap().generation;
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
        "UPDATE github_check_schedules SET lease_expires_at = statement_timestamp() - interval '1 second'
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
    test.server.abort();
}
