use std::path::Path;

use axum::{
    Router,
    body::{Body, to_bytes},
    http::{Request, StatusCode, header},
};
use serde_json::{Value, json};
use sqlx::PgPool;
use tower::ServiceExt;

use crate::{
    AppState,
    access::{self, AccessPolicy, Role},
    deployment_check::live::{Probe, ProbeId, Report},
};

use super::{NextStep, next_step};

const ORIGIN: &str = "http://127.0.0.1:3000";
const SETUP_CHECK: &str = "/api/workspace/setup-check";

async fn sign_in(pool: &PgPool, app: &Router, workspace: &str, member: &str, role: Role) -> String {
    let code = access::issue_code(pool, workspace, member, role, None)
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
    sqlx::migrate!().run(&pool).await.unwrap();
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
        assert_eq!(get(&app, Some(cookie)).await.0, StatusCode::NOT_FOUND);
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
    sqlx::migrate!().run(&pool).await.unwrap();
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
