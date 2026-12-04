//! Database-backed route tests on a local stand-in for Slack.

use std::sync::Arc;

use axum::{
    Extension, Json,
    extract::State,
    http::{HeaderMap, header},
};
use serde_json::json;
use sqlx::PgPool;

use super::contract::{FakeSlack, member, page};
use crate::{
    AppState,
    access::{self, AccessPolicy, Role},
    slack_connector::{
        Config, Install,
        routes::{self, ChoiceRequest},
        schedule,
    },
};

const TOKEN: &str = "xoxp-1111-2222-3333-northwind";

async fn database() -> PgPool {
    let pool = PgPool::connect(
        &std::env::var("OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL").unwrap(),
    )
    .await
    .unwrap();
    crate::MIGRATIONS.run(&pool).await.unwrap();
    pool
}

async fn session(pool: &PgPool, workspace: &str, member: &str, role: Role) -> HeaderMap {
    let mut tx = pool.begin().await.unwrap();
    access::grant(&mut tx, workspace, member, role, None)
        .await
        .unwrap();
    let token = access::random_token().unwrap();
    let digest = access::digest_token(&token).unwrap();
    sqlx::query("INSERT INTO sessions(digest,workspace_id,member_id) VALUES ($1,$2,$3)")
        .bind(digest.as_slice())
        .bind(workspace)
        .bind(member)
        .execute(&mut *tx)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    let mut headers = HeaderMap::new();
    headers.insert(
        header::COOKIE,
        format!("oc_loopback_session={token}").parse().unwrap(),
    );
    headers.insert(header::ORIGIN, "http://localhost:3000".parse().unwrap());
    headers
}

fn state(pool: &PgPool) -> AppState {
    AppState {
        pool: pool.clone(),
        access: AccessPolicy::new("http://localhost:3000", false, false).unwrap(),
        github: None,
        oidc: None,
        evidence_store: None,
    }
}

fn auth_test(team: &str) -> (&'static str, u16, serde_json::Value) {
    (
        "auth.test",
        200,
        json!({"ok": true, "team": "Northwind", "team_id": team, "user_id": "U0PRIYA", "user": "priya"}),
    )
}

fn choice(
    limit: Option<i32>,
) -> Result<Json<ChoiceRequest>, axum::extract::rejection::JsonRejection> {
    Ok(Json(
        serde_json::from_value(json!({"intervalHours": 24, "maxOwnersAndAdmins": limit})).unwrap(),
    ))
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn a_token_file_install_runs_every_test_and_disconnect_revokes_the_token() {
    let pool = database().await;
    let state = state(&pool);
    let workspace = access::random_token().unwrap();
    let operator = session(&pool, &workspace, "priya", Role::Operator).await;
    let fake = FakeSlack::start(vec![
        auth_test("T0NORTHWIND"),
        auth_test("T0NORTHWIND"),
        (
            "users.list",
            200,
            page(
                vec![
                    member("U0PRIYA", "Priya Shah", "owner", Some(true)),
                    member("U0MARCUS", "Marcus Lee", "admin", Some(true)),
                    member("U0AMARA", "Amara Okafor", "member", Some(false)),
                ],
                "",
            ),
        ),
        ("auth.revoke", 200, json!({"ok": true, "revoked": true})),
    ])
    .await;
    let config = Config::fixture(
        workspace.clone(),
        Install::TokenFile(TOKEN.to_owned()),
        fake.slack.clone(),
    );
    let extension = || Some(Extension(config.clone()));

    let started = routes::start(
        State(state.clone()),
        extension(),
        operator.clone(),
        choice(Some(1)),
    )
    .await
    .map_err(|error| error.0)
    .unwrap();
    assert!(started.authorization_url.is_none());
    let stored: Vec<u8> =
        sqlx::query_scalar("SELECT sealed_token FROM slack_connections WHERE workspace_id = $1")
            .bind(&workspace)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert!(!stored.windows(4).any(|window| window == b"xoxp"));

    let ran = routes::run_now(State(state.clone()), extension(), operator.clone())
        .await
        .map_err(|error| error.0)
        .unwrap();
    let run = ran.0.latest_run.as_ref().unwrap();
    let outcomes: Vec<(&str, &str)> = run
        .checks
        .0
        .iter()
        .map(|check| (check.rule_id.as_str(), check.outcome.as_str()))
        .collect();
    assert_eq!(
        outcomes,
        [
            ("slack.admins-2fa-or-sso", "passed"),
            ("slack.all-users-2fa-or-sso", "insufficient_evidence"),
            ("slack.owner-admin-count", "failed"),
        ]
    );
    let recorded: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM connector_check_records WHERE workspace_id = $1 AND provider = 'slack'",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(recorded, 3);

    let disconnected = routes::disconnect(State(state.clone()), extension(), operator.clone())
        .await
        .map_err(|error| error.0)
        .unwrap();
    assert!(disconnected.0.connection.is_none());
    assert!(
        fake.calls
            .lock()
            .unwrap()
            .contains(&"auth.revoke".to_owned())
    );
    let left: i64 =
        sqlx::query_scalar("SELECT count(*) FROM slack_connections WHERE workspace_id = $1")
            .bind(&workspace)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(left, 0);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn a_scheduled_run_records_every_test_once_and_waits_for_the_next_due_time() {
    let pool = database().await;
    let state = state(&pool);
    let workspace = access::random_token().unwrap();
    let operator = session(&pool, &workspace, "priya", Role::Operator).await;
    let fake = FakeSlack::start(vec![
        auth_test("T0NORTHWIND"),
        auth_test("T0NORTHWIND"),
        (
            "users.list",
            200,
            page(
                vec![member("U0PRIYA", "Priya Shah", "owner", Some(true))],
                "",
            ),
        ),
    ])
    .await;
    let config = Config::fixture(
        workspace.clone(),
        Install::TokenFile(TOKEN.to_owned()),
        fake.slack.clone(),
    );
    let started = routes::start(
        State(state),
        Some(Extension(config.clone())),
        operator,
        choice(Some(1)),
    )
    .await
    .map_err(|error| error.0)
    .unwrap();
    assert!(started.authorization_url.is_none());

    assert_eq!(schedule::run_once(&pool, &config).await, Ok(true));
    let checks: Vec<(String, String)> = sqlx::query_as(
        "SELECT record.rule_id, checks.status::text FROM connector_check_records record
         JOIN checks ON checks.workspace_id = record.workspace_id AND checks.id = record.check_id
         WHERE record.workspace_id = $1 AND record.provider = 'slack' ORDER BY record.rule_id",
    )
    .bind(&workspace)
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(
        checks,
        [
            ("slack.admins-2fa-or-sso".to_owned(), "passed".to_owned()),
            ("slack.all-users-2fa-or-sso".to_owned(), "passed".to_owned()),
            ("slack.owner-admin-count".to_owned(), "passed".to_owned()),
        ]
    );
    let trigger: String =
        sqlx::query_scalar("SELECT trigger FROM slack_runs WHERE workspace_id = $1")
            .bind(&workspace)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(trigger, "scheduled");
    // The next run is due one interval later, so an immediate second poll runs nothing.
    assert_eq!(schedule::run_once(&pool, &config).await, Ok(false));
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn an_install_into_another_team_is_refused_and_stores_nothing() {
    let pool = database().await;
    let state = state(&pool);
    let workspace = access::random_token().unwrap();
    let operator = session(&pool, &workspace, "priya", Role::Operator).await;
    let fake = FakeSlack::start(vec![auth_test("T0CONTOSO")]).await;
    let config = Config::fixture(
        workspace.clone(),
        Install::TokenFile(TOKEN.to_owned()),
        fake.slack.clone(),
    );
    let refused = routes::start(
        State(state),
        Some(Extension(config)),
        operator,
        choice(None),
    )
    .await
    .unwrap_err();
    assert_eq!(refused.0, axum::http::StatusCode::CONFLICT);
    let stored: i64 =
        sqlx::query_scalar("SELECT count(*) FROM slack_connections WHERE workspace_id = $1")
            .bind(&workspace)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(stored, 0);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn only_an_operator_of_the_configured_workspace_reaches_the_connection() {
    let pool = database().await;
    let state = state(&pool);
    let workspace = access::random_token().unwrap();
    let other = access::random_token().unwrap();
    let fake = FakeSlack::start(Vec::new()).await;
    let config: Arc<Config> = Config::fixture(
        workspace.clone(),
        Install::OAuth {
            client_id: "1111.2222".to_owned(),
            client_secret: "northwind-client-secret".to_owned(),
            redirect_uri: "https://compliance.northwind.example/api/connectors/slack/callback"
                .to_owned(),
        },
        fake.slack.clone(),
    );
    for (member, role) in [
        ("amara", Role::Reviewer),
        ("marcus", Role::Tester),
        ("li", Role::Participant),
    ] {
        let headers = session(&pool, &workspace, member, role).await;
        assert!(
            routes::read(
                State(state.clone()),
                Some(Extension(config.clone())),
                headers.clone()
            )
            .await
            .is_err()
        );
        assert!(
            routes::start(
                State(state.clone()),
                Some(Extension(config.clone())),
                headers.clone(),
                choice(None)
            )
            .await
            .is_err()
        );
        assert!(
            routes::run_now(
                State(state.clone()),
                Some(Extension(config.clone())),
                headers.clone()
            )
            .await
            .is_err()
        );
        assert!(
            routes::disconnect(
                State(state.clone()),
                Some(Extension(config.clone())),
                headers
            )
            .await
            .is_err()
        );
    }
    // An operator of another workspace sees no connector and cannot start one.
    let foreign = session(&pool, &other, "marcus", Role::Operator).await;
    let read = routes::read(
        State(state.clone()),
        Some(Extension(config.clone())),
        foreign.clone(),
    )
    .await
    .map_err(|error| error.0)
    .unwrap();
    assert!(!read.0.configured);
    let refused = routes::start(
        State(state.clone()),
        Some(Extension(config.clone())),
        foreign,
        choice(None),
    )
    .await
    .unwrap_err();
    assert_eq!(refused.0, axum::http::StatusCode::NOT_FOUND);

    // The operator's install URL asks for the read scope only and is bound to the session.
    let operator = session(&pool, &workspace, "priya", Role::Operator).await;
    let started = routes::start(
        State(state),
        Some(Extension(config)),
        operator,
        choice(None),
    )
    .await
    .map_err(|error| error.0)
    .unwrap();
    let url = url::Url::parse(started.authorization_url.as_deref().unwrap()).unwrap();
    let scopes = url
        .query_pairs()
        .find(|(key, _)| key == "user_scope")
        .unwrap()
        .1
        .into_owned();
    assert_eq!(scopes, "users:read");
    assert!(url.query_pairs().all(|(key, _)| key != "scope"));
}
