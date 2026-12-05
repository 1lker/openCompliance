use std::{
    future::{Future, poll_fn},
    num::NonZeroU64,
    path::Path,
    pin::pin,
    process::Command,
    sync::{
        Arc,
        atomic::{AtomicU32, Ordering},
    },
    task::Poll,
};

use axum::{
    Router,
    body::{Body, to_bytes},
    http::{HeaderMap, Method, Request, StatusCode, header},
};
use serde_json::{Value, json};
use sqlx::PgPool;
use tokio::{net::TcpListener, sync::Notify};
use tower::ServiceExt;
use url::Url;

use crate::{
    AppState,
    access::{self, AccessPolicy, Role},
    deployment_check::live::{Probe, ProbeId, Report, Setup, Target, Thresholds},
    github_routes::Connection,
    github_transport::{AppCredentials, GitHubTransport},
    route_guard_app,
};

use super::{InFlight, NextStep, SetupCheck, check, next_step};

const ORIGIN: &str = "http://127.0.0.1:3000";
const SETUP_CHECK: &str = "/api/workspace/setup-check";

async fn sign_in(pool: &PgPool, app: &Router, workspace: &str, member: &str, role: Role) -> String {
    let code = crate::members::codes::issue_code(pool, workspace, member, role, None)
        .await
        .unwrap();
    let response = app
        .clone()
        .oneshot(
            Request::post("/api/session")
                .header(header::ORIGIN, ORIGIN)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(json!({"code":code}).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::NO_CONTENT);
    response.headers()[header::SET_COOKIE]
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_owned()
}

async fn get(app: &Router, cookie: Option<&str>) -> (StatusCode, Value) {
    let mut request = Request::get(SETUP_CHECK);
    if let Some(cookie) = cookie {
        request = request.header(header::COOKIE, cookie);
    }
    let response = app
        .clone()
        .oneshot(request.body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
    let status = response.status();
    let bytes = to_bytes(response.into_body(), 64 * 1024).await.unwrap();
    (status, serde_json::from_slice(&bytes).unwrap())
}

fn status_of<'a>(body: &'a Value, id: &str) -> (&'a str, &'a str) {
    let probe = body["probes"]
        .as_array()
        .unwrap()
        .iter()
        .find(|probe| probe["id"] == id)
        .unwrap_or_else(|| panic!("{id} is reported"));
    (
        probe["status"].as_str().unwrap(),
        probe["code"].as_str().unwrap(),
    )
}

#[test]
fn the_next_step_follows_failures_then_existing_checks_then_the_connector() {
    let failing = Report::new(vec![Probe::failed(
        ProbeId::OidcDiscovery,
        "issuer_discovery_failed",
        "Fix.",
    )]);
    let github = Report::new(vec![Probe::ok(ProbeId::GithubApp, "repository_visible")]);
    let no_connector = Report::new(vec![Probe::skipped(
        ProbeId::GithubApp,
        "not_enabled",
        "Not enabled.",
    )]);
    assert_eq!(next_step(&failing, true), NextStep::FixFailedProbes);
    assert_eq!(next_step(&failing, false), NextStep::FixFailedProbes);
    assert_eq!(next_step(&github, true), NextStep::OpenEvidence);
    assert_eq!(next_step(&github, false), NextStep::OpenGithubConnection);
    assert_eq!(next_step(&no_connector, false), NextStep::EnableConnector);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn only_an_operator_reads_the_setup_check_for_its_own_workspace() {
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
    let other_workspace = access::random_token().unwrap();
    let state = AppState {
        pool: pool.clone(),
        evidence_store: None,
        access: AccessPolicy::new(ORIGIN, false, false).unwrap(),
        oidc: None,
        github: None,
    };
    let app = crate::app(state, Path::new("unused"));
    let operator = sign_in(&pool, &app, &workspace, "owner", Role::Operator).await;
    let other_operator = sign_in(&pool, &app, &other_workspace, "owner", Role::Operator).await;
    let reviewer = sign_in(&pool, &app, &workspace, "reviewer", Role::Reviewer).await;
    let tester = sign_in(&pool, &app, &workspace, "tester", Role::Tester).await;
    let participant = sign_in(&pool, &app, &workspace, "participant", Role::Participant).await;

    assert_eq!(get(&app, None).await.0, StatusCode::UNAUTHORIZED);
    for cookie in [&reviewer, &tester, &participant] {
        assert_eq!(get(&app, Some(cookie)).await.0, StatusCode::FORBIDDEN);
    }
    let (status, own) = get(&app, Some(&operator)).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(own["access"]["workspaceId"], workspace.as_str());
    assert_eq!(own["access"]["role"], "operator");
    assert_eq!(
        status_of(&own, "active_operator"),
        ("ok", "operator_present")
    );
    assert_eq!(status_of(&own, "oidc_discovery").0, "skipped");
    assert_eq!(status_of(&own, "tls_certificate").0, "skipped");
    assert_eq!(status_of(&own, "clock_skew").0, "ok");
    assert_eq!(own["ready"], true);
    assert_eq!(own["nextStep"], "enable_connector");
    sqlx::query(
        "INSERT INTO checks (workspace_id,id,title,description,repository,checked_at,status,rule)
         VALUES ($1,'check-one','Fixture','Synthetic','fixture/evidence','2026-01-01','passed','Fixture')",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();
    let (_, with_checks) = get(&app, Some(&operator)).await;
    assert_eq!(with_checks["nextStep"], "open_evidence");

    let (status, other) = get(&app, Some(&other_operator)).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(other["access"]["workspaceId"], other_workspace.as_str());
    assert!(!other.to_string().contains(&workspace));
    assert!(!own.to_string().contains(&other_workspace));
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn the_setup_check_does_not_exist_in_public_demo_mode() {
    let pool = PgPool::connect(
        &std::env::var("OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL").unwrap(),
    )
    .await
    .unwrap();
    open_compliance_migrations::MIGRATOR
        .run(&pool)
        .await
        .unwrap();
    let state = AppState {
        pool,
        evidence_store: None,
        access: AccessPolicy::new(ORIGIN, true, true).unwrap(),
        oidc: None,
        github: None,
    };
    let app = crate::app(state, Path::new("unused"));
    assert_eq!(get(&app, None).await.0, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn requests_that_arrive_during_a_run_share_it_instead_of_starting_another() {
    let runs = InFlight::<u32>::new();
    let started = AtomicU32::new(0);
    let release = Notify::new();
    let start = || async {
        started.fetch_add(1, Ordering::SeqCst);
        release.notified().await;
        7
    };
    let mut first = pin!(runs.run("workspace", start));
    let mut second = pin!(runs.run("workspace", start));
    poll_fn(|context| {
        assert!(first.as_mut().poll(context).is_pending());
        assert!(second.as_mut().poll(context).is_pending());
        Poll::Ready(())
    })
    .await;
    assert_eq!(started.load(Ordering::SeqCst), 1);
    release.notify_one();
    let (first, second) = tokio::join!(first, second);
    assert!(Arc::ptr_eq(&first, &second));
    assert_eq!(*first, 7);
    assert_eq!(*runs.run("workspace", || async { 8 }).await, 8);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn another_workspaces_connector_reads_exactly_like_no_connector() {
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
    let other_workspace = access::random_token().unwrap();
    let state = AppState {
        pool: pool.clone(),
        evidence_store: None,
        access: AccessPolicy::new(ORIGIN, false, false).unwrap(),
        oidc: None,
        github: None,
    };
    let app = crate::app(state.clone(), Path::new("unused"));
    let cookie = sign_in(&pool, &app, &workspace, "owner", Role::Operator).await;
    let mut headers = HeaderMap::new();
    headers.insert(header::COOKIE, cookie.parse().unwrap());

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
    let closed = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let api = Url::parse(&format!("http://{}/", closed.local_addr().unwrap())).unwrap();
    drop(closed);
    let connector = Connection::fixture(
        other_workspace,
        AppCredentials::new(
            NonZeroU64::new(1).unwrap(),
            NonZeroU64::new(2).unwrap(),
            &key.stdout,
        )
        .unwrap(),
        GitHubTransport::with_api(api).unwrap(),
    );
    let target = |github: Setup<Connection>| Target {
        origin: ORIGIN.to_owned(),
        public_demo: false,
        oidc: Setup::Disabled,
        github,
        google: Setup::Disabled,
        google_cloud: Setup::Disabled,
        aws: Ok(None),
        prowler_workspace: Setup::Disabled,
        azure: Setup::Disabled,
        evidence_directory: None,
        thresholds: Thresholds::from_environment(),
    };
    let github_app = |report: &SetupCheck| {
        let probe = report
            .probes
            .iter()
            .find(|probe| probe.id == ProbeId::GithubApp)
            .unwrap();
        serde_json::to_value(probe).unwrap()
    };

    let serve = |target| {
        route_guard_app::serving(
            &state.access,
            Method::GET,
            "/workspace/setup-check",
            check(&state, &headers, target),
        )
    };
    let (disabled, ready) = (target(Setup::Disabled), target(Setup::Ready(connector)));
    let Ok(without) = serve(&disabled).await else {
        panic!("the operator reads the setup check");
    };
    let Ok(with_other) = serve(&ready).await else {
        panic!("the operator reads the setup check");
    };
    assert_eq!(github_app(&with_other), github_app(&without));
    assert_eq!(with_other.next_step, without.next_step);
    assert_eq!(with_other.ready, without.ready);
}
