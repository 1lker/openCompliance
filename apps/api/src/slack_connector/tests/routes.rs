//! Database-backed route tests on a local stand-in for Slack.

use std::{future::Future, path::Path, sync::Arc};

use axum::{
    Extension, Form, Json, Router,
    body::{Body, to_bytes},
    extract::State,
    http::{HeaderMap, Method, Request, StatusCode, header},
};
use chrono::{Days, Duration, NaiveDate, Utc};
use open_compliance_connectors::hr_roster::{self, Person, Roster, Status};
use serde_json::{Value, json};
use sqlx::PgPool;
use tower::ServiceExt;

use super::contract::{FakeSlack, member, page};
use crate::{
    AppState,
    access::{self, AccessPolicy, Role},
    connector_contract::{Outcome, Provider, portable},
    control_register::starter_controls::library,
    slack_connector::{
        ClientSecret, Config, Install,
        client::{Slack, UserToken},
        routes::{self, Callback, ChoiceRequest},
        rules::{ADMIN_USERS_READ, LEAVERS_DEACTIVATED, USERS_READ_EMAIL},
        schedule, store,
    },
    test_catalog,
};

const TOKEN: &str = "xoxp-1111-2222-3333-northwind";
const OTHER_TOKEN: &str = "xoxp-1111-2222-4444-northwind";

fn token_file(token: &str) -> Install {
    Install::TokenFile(UserToken::parse(token).unwrap())
}

fn oauth() -> Install {
    Install::OAuth {
        client_id: "1111.2222".to_owned(),
        client_secret: ClientSecret::new("northwind-client-secret".to_owned()),
        redirect_uri: "https://compliance.northwind.example/api/connectors/slack/callback"
            .to_owned(),
    }
}

/// Runs `future` as an operator route of the Slack connection, as the route guard admits it.
async fn as_route<F: Future>(state: &AppState, future: F) -> F::Output {
    crate::route_guard_app::serving(
        &state.access,
        Method::POST,
        "/connectors/slack/start",
        future,
    )
    .await
}

async fn database() -> PgPool {
    crate::test_support::connect_and_migrate_env("OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL")
        .await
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
    enterprise_choice(limit, false)
}

fn enterprise_choice(
    limit: Option<i32>,
    enterprise: bool,
) -> Result<Json<ChoiceRequest>, axum::extract::rejection::JsonRejection> {
    Ok(Json(
        serde_json::from_value(json!({
            "intervalHours": 24, "maxOwnersAndAdmins": limit, "enterpriseInstall": enterprise,
        }))
        .unwrap(),
    ))
}

fn access_reply(
    team: serde_json::Value,
    enterprise: serde_json::Value,
    org: bool,
) -> serde_json::Value {
    json!({"ok": true, "app_id": "A1", "authed_user": {"id": "U0PRIYA", "scope": "users:read,users:read.email",
        "access_token": TOKEN, "token_type": "user"}, "team": team, "enterprise": enterprise,
        "is_enterprise_install": org})
}

fn enterprise_auth_test(team: &str) -> (&'static str, u16, serde_json::Value) {
    (
        "auth.test",
        200,
        json!({"ok": true, "team": "Northwind", "team_id": team, "user_id": "U0PRIYA",
               "user": "priya", "enterprise_id": "E0NORTHWIND"}),
    )
}

/// Starts an OAuth install and returns its state.
async fn install_state(
    state: &AppState,
    config: &Arc<Config>,
    headers: &HeaderMap,
    enterprise: bool,
) -> String {
    let started = routes::start(
        State(state.clone()),
        Some(Extension(config.clone())),
        headers.clone(),
        enterprise_choice(Some(5), enterprise),
    )
    .await
    .map_err(|error| error.status())
    .unwrap();
    let url = url::Url::parse(started.authorization_url.as_deref().unwrap()).unwrap();
    url.query_pairs()
        .find(|(key, _)| key == "state")
        .unwrap()
        .1
        .into_owned()
}

/// Submits the install's form: `Ok` when it lands on the Slack screen connected, otherwise the
/// reason the screen is given.
async fn complete(
    state: &AppState,
    config: &Arc<Config>,
    headers: &HeaderMap,
    install_state: &str,
) -> Result<(), String> {
    let form: Callback =
        serde_json::from_value(json!({"state": install_state, "code": "1111.2222.abcdef"}))
            .unwrap();
    let response = routes::complete(
        State(state.clone()),
        Some(Extension(config.clone())),
        headers.clone(),
        Form(form),
    )
    .await;
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    let location = response.headers()[header::LOCATION]
        .to_str()
        .unwrap()
        .to_owned();
    let url = url::Url::parse("https://compliance.northwind.example")
        .unwrap()
        .join(&location)
        .unwrap();
    assert_eq!(url.path(), "/slack");
    match url.query_pairs().find(|(key, _)| key == "slackError") {
        None => Ok(()),
        Some((_, reason)) => Err(reason.into_owned()),
    }
}

async fn count(pool: &PgPool, query: &str, workspace: &str) -> i64 {
    sqlx::query_scalar(sqlx::AssertSqlSafe(query))
        .bind(workspace)
        .fetch_one(pool)
        .await
        .unwrap()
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
    let config = Config::fixture(workspace.clone(), token_file(TOKEN), fake.slack.clone());
    let extension = || Some(Extension(config.clone()));
    as_route(&state, async {
    let started = routes::start(
        State(state.clone()),
        extension(),
        operator.clone(),
        choice(Some(1)),
    )
    .await
    .map_err(|error| error.status())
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
        .map_err(|error| error.status())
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
            ("slack.leavers-deactivated", "insufficient_evidence"),
        ]
    );
    let recorded: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM connector_check_records WHERE workspace_id = $1 AND provider = 'slack'",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(recorded, 4);

    let disconnected = routes::disconnect(State(state.clone()), extension(), operator.clone())
        .await
        .map_err(|error| error.status())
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
    })
    .await;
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
    let config = Config::fixture(workspace.clone(), token_file(TOKEN), fake.slack.clone());
    let started = as_route(
        &state,
        routes::start(
            State(state.clone()),
            Some(Extension(config.clone())),
            operator,
            choice(Some(1)),
        ),
    )
    .await
    .map_err(|error| error.status())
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
            (
                "slack.leavers-deactivated".to_owned(),
                "insufficient_evidence".to_owned()
            ),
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
    let config = Config::fixture(workspace.clone(), token_file(TOKEN), fake.slack.clone());
    let refused = as_route(
        &state,
        routes::start(
            State(state.clone()),
            Some(Extension(config)),
            operator,
            choice(None),
        ),
    )
    .await
    .unwrap_err();
    assert_eq!(refused.status(), StatusCode::CONFLICT);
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
    let config: Arc<Config> = Config::fixture(workspace.clone(), oauth(), fake.slack.clone());
    as_route(&state, async {
        for (member, role) in [
            ("amara", Role::Reviewer),
            ("marcus", Role::Tester),
            ("li", Role::Participant),
        ] {
            let headers = session(&pool, &workspace, member, role).await;
            let extension = || Some(Extension(config.clone()));
            let refusals = [
                routes::read(State(state.clone()), extension(), headers.clone())
                    .await
                    .map(|_| ())
                    .unwrap_err(),
                routes::start(
                    State(state.clone()),
                    extension(),
                    headers.clone(),
                    choice(None),
                )
                .await
                .map(|_| ())
                .unwrap_err(),
                routes::run_now(State(state.clone()), extension(), headers.clone())
                    .await
                    .map(|_| ())
                    .unwrap_err(),
                routes::disconnect(State(state.clone()), extension(), headers)
                    .await
                    .map(|_| ())
                    .unwrap_err(),
            ];
            // A role the routes do not admit is refused by the route guard's rule.
            for error in refusals {
                assert_eq!(error.status(), crate::route_guard::WRONG_ROLE);
            }
        }
        // An operator of another workspace sees no connector and cannot start one.
        let foreign = session(&pool, &other, "marcus", Role::Operator).await;
        let read = routes::read(
            State(state.clone()),
            Some(Extension(config.clone())),
            foreign.clone(),
        )
        .await
        .map_err(|error| error.status())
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
        assert_eq!(refused.status(), StatusCode::NOT_FOUND);

        // The operator's install URL asks for the read scope only and is bound to the session.
        let operator = session(&pool, &workspace, "priya", Role::Operator).await;
        let started = routes::start(
            State(state.clone()),
            Some(Extension(config.clone())),
            operator,
            choice(None),
        )
        .await
        .map_err(|error| error.status())
        .unwrap();
        let url = url::Url::parse(started.authorization_url.as_deref().unwrap()).unwrap();
        let scopes = url
            .query_pairs()
            .find(|(key, _)| key == "user_scope")
            .unwrap()
            .1
            .into_owned();
        assert_eq!(scopes, "users:read,users:read.email");
        assert!(url.query_pairs().all(|(key, _)| key != "scope"));
    })
    .await;
}

const CONNECTIONS: &str = "SELECT count(*) FROM slack_connections WHERE workspace_id = $1";
const INSTALL_STATES: &str = "SELECT count(*) FROM slack_install_states WHERE workspace_id = $1";
const RUNS: &str = "SELECT count(*) FROM slack_runs WHERE workspace_id = $1";

fn oauth_config(slack: Slack, workspace: &str, team: &str) -> Arc<Config> {
    Config::fixture_for_team(workspace.to_owned(), team, oauth(), slack)
}

#[tokio::test]
async fn slacks_return_never_ends_on_an_error_body_and_a_server_without_slack_has_none() {
    let fake = FakeSlack::start(Vec::new()).await;
    let config = oauth_config(fake.slack.clone(), "northwind", "T0NORTHWIND");
    let back = |config: Option<Arc<Config>>, query: serde_json::Value| async move {
        let response = routes::callback(
            config.map(Extension),
            axum::extract::Query(serde_json::from_value(query).unwrap()),
        )
        .await;
        let location = response
            .headers()
            .get(header::LOCATION)
            .map(|value| value.to_str().unwrap().to_owned());
        (response.status(), location)
    };
    // A cancelled or malformed return goes back to the Slack screen, which names the reason.
    for (query, reason) in [
        (json!({"error": "access_denied"}), "slack_install_cancelled"),
        (
            json!({"state": "not-a-state", "code": "1111.2222.abcdef"}),
            "invalid_slack_connection",
        ),
        (json!({}), "invalid_slack_connection"),
    ] {
        assert_eq!(
            back(Some(config.clone()), query).await,
            (
                StatusCode::SEE_OTHER,
                Some(format!("/slack?slackError={reason}"))
            )
        );
    }
    // An approved install gets the same-origin form that posts to /complete.
    let state = "a".repeat(64);
    assert_eq!(
        back(
            Some(config.clone()),
            json!({"state": state, "code": "1111.2222.abcdef"})
        )
        .await,
        (StatusCode::OK, None)
    );
    // A server without Slack answers like any route of a connector it does not have.
    assert_eq!(
        back(None, json!({"error": "access_denied"})).await,
        (StatusCode::NOT_FOUND, None)
    );
    assert_eq!(fake.count("oauth.v2.access"), 0);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn the_install_is_bound_to_the_operators_session_expires_and_is_used_once() {
    let pool = database().await;
    let state = state(&pool);
    let workspace = access::random_token().unwrap();
    let priya = session(&pool, &workspace, "priya", Role::Operator).await;
    let marcus = session(&pool, &workspace, "marcus", Role::Operator).await;
    let reviewer = session(&pool, &workspace, "amara", Role::Reviewer).await;
    let fake = FakeSlack::start(vec![
        (
            "oauth.v2.access",
            200,
            access_reply(
                json!({"id": "T0NORTHWIND", "name": "Northwind"}),
                json!(null),
                false,
            ),
        ),
        auth_test("T0NORTHWIND"),
    ])
    .await;
    let config = oauth_config(fake.slack.clone(), &workspace, "T0NORTHWIND");
    as_route(&state, async {
        let first = install_state(&state, &config, &priya, false).await;
        // Another operator's session, a reviewer and an expired state never reach Slack.
        assert_eq!(
            complete(&state, &config, &marcus, &first).await,
            Err("invalid_slack_connection".to_owned())
        );
        assert_eq!(
            complete(&state, &config, &reviewer, &first).await,
            Err("role_not_allowed".to_owned())
        );
        sqlx::query(
            "UPDATE slack_install_states SET expires_at = statement_timestamp() - interval '1 second'
             WHERE workspace_id = $1",
        )
        .bind(&workspace)
        .execute(&pool)
        .await
        .unwrap();
        assert_eq!(
            complete(&state, &config, &priya, &first).await,
            Err("invalid_slack_connection".to_owned())
        );
        assert_eq!(fake.count("oauth.v2.access"), 0);
        assert_eq!(count(&pool, CONNECTIONS, &workspace).await, 0);

        // The operator's own install connects once; the same state cannot be used again.
        let second = install_state(&state, &config, &priya, false).await;
        assert_eq!(complete(&state, &config, &priya, &second).await, Ok(()));
        assert_eq!(count(&pool, CONNECTIONS, &workspace).await, 1);
        assert_eq!(
            complete(&state, &config, &priya, &second).await,
            Err("invalid_slack_connection".to_owned())
        );
        assert_eq!(fake.count("oauth.v2.access"), 1);
    })
    .await;
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn an_install_slack_issued_for_another_team_is_revoked_and_its_state_is_used_up() {
    let pool = database().await;
    let state = state(&pool);
    let workspace = access::random_token().unwrap();
    let priya = session(&pool, &workspace, "priya", Role::Operator).await;
    let contoso = access_reply(
        json!({"id": "T0CONTOSO", "name": "Contoso"}),
        json!(null),
        false,
    );
    let fake = FakeSlack::start(vec![
        ("oauth.v2.access", 200, contoso.clone()),
        ("oauth.v2.access", 200, contoso),
        ("auth.revoke", 200, json!({"ok": true, "revoked": true})),
        ("auth.revoke", 200, json!({"ok": true, "revoked": true})),
    ])
    .await;
    let config = oauth_config(fake.slack.clone(), &workspace, "T0NORTHWIND");
    as_route(&state, async {
        let install = install_state(&state, &config, &priya, false).await;
        assert_eq!(
            complete(&state, &config, &priya, &install).await,
            Err("slack_team_mismatch".to_owned())
        );
        assert_eq!(fake.count("auth.revoke"), 1);
        assert_eq!(count(&pool, CONNECTIONS, &workspace).await, 0);
        // The refused install used up its state: submitting it again never reaches Slack.
        assert_eq!(count(&pool, INSTALL_STATES, &workspace).await, 0);
        assert_eq!(
            complete(&state, &config, &priya, &install).await,
            Err("invalid_slack_connection".to_owned())
        );
        assert_eq!(fake.count("oauth.v2.access"), 1);
    })
    .await;
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn the_enterprise_install_is_offered_only_where_the_server_accepts_the_organization() {
    let pool = database().await;
    let state = state(&pool);

    // The server accepts the workspace (T…): an Enterprise workspace connected without the admin
    // scope is not offered an org-level install, which Slack would issue for the organization.
    let workspace = access::random_token().unwrap();
    let priya = session(&pool, &workspace, "priya", Role::Operator).await;
    let fake = FakeSlack::start(vec![enterprise_auth_test("T0NORTHWIND")]).await;
    let config = Config::fixture(workspace.clone(), token_file(TOKEN), fake.slack.clone());
    as_route(&state, async {
        assert!(
            routes::start(
                State(state.clone()),
                Some(Extension(config.clone())),
                priya.clone(),
                choice(Some(5)),
            )
            .await
            .map_err(|error| error.status())
            .unwrap()
            .authorization_url
            .is_none()
        );
        let read = routes::read(
            State(state.clone()),
            Some(Extension(config.clone())),
            priya.clone(),
        )
        .await
        .map_err(|error| error.status())
        .unwrap();
        let value = serde_json::to_value(&read.0).unwrap();
        assert_eq!(value["connection"]["enterpriseScopeMissing"], true);
        assert_eq!(value["enterpriseInstallOffered"], false);
        let refused = routes::start(
            State(state.clone()),
            Some(Extension(config.clone())),
            priya.clone(),
            enterprise_choice(Some(5), true),
        )
        .await
        .unwrap_err();
        assert_eq!(refused.status(), StatusCode::CONFLICT);
    })
    .await;

    // The server accepts the organization (E…): the org-level install is offered and connects.
    let workspace = access::random_token().unwrap();
    let priya = session(&pool, &workspace, "priya", Role::Operator).await;
    let fake = FakeSlack::start(vec![
        (
            "oauth.v2.access",
            200,
            access_reply(
                json!(null),
                json!({"id": "E0NORTHWIND", "name": "Northwind"}),
                true,
            ),
        ),
        enterprise_auth_test("T0NORTHWIND"),
    ])
    .await;
    let config = oauth_config(fake.slack.clone(), &workspace, "E0NORTHWIND");
    as_route(&state, async {
        let read = routes::read(
            State(state.clone()),
            Some(Extension(config.clone())),
            priya.clone(),
        )
        .await
        .map_err(|error| error.status())
        .unwrap();
        assert_eq!(
            serde_json::to_value(&read.0).unwrap()["enterpriseInstallOffered"],
            true
        );
        let install = install_state(&state, &config, &priya, true).await;
        assert_eq!(complete(&state, &config, &priya, &install).await, Ok(()));
        let read = routes::read(
            State(state.clone()),
            Some(Extension(config.clone())),
            priya.clone(),
        )
        .await
        .map_err(|error| error.status())
        .unwrap();
        let value = serde_json::to_value(&read.0).unwrap();
        assert_eq!(value["enterpriseInstallOffered"], true);
        assert_eq!(value["connection"]["enterpriseInstall"], true);
        assert_eq!(fake.count("auth.revoke"), 0);
    })
    .await;
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn an_org_level_install_records_the_workspace_it_read_and_its_admin_listings() {
    let pool = database().await;
    let state = state(&pool);
    let workspace = access::random_token().unwrap();
    let priya = session(&pool, &workspace, "priya", Role::Operator).await;
    let users = || {
        (
            "users.list",
            200,
            page(
                vec![
                    member("U0PRIYA", "Priya Shah", "owner", Some(true)),
                    member("U0MARCUS", "Marcus Lee", "member", Some(true)),
                ],
                "",
            ),
        )
    };
    let everyone = json!({"ok": true, "users": [
        {"id": "U0PRIYA", "has_2fa": true, "has_sso": false},
        {"id": "U0MARCUS", "has_2fa": true, "has_sso": false},
    ], "response_metadata": {"next_cursor": ""}});
    // Marcus Lee is an organization admin, which users.list does not show.
    let admins_and_owners = everyone.clone();
    let deactivated_empty =
        json!({"ok": true, "users": [], "response_metadata": {"next_cursor": ""}});
    let fake = FakeSlack::start(vec![
        enterprise_auth_test("T0NORTHWIND"),
        enterprise_auth_test("T0NORTHWIND"),
        enterprise_auth_test("T0NORTHWIND"),
        users(),
        users(),
        ("admin.users.list", 200, everyone.clone()),
        ("admin.users.list", 200, deactivated_empty.clone()),
        ("admin.users.list", 200, admins_and_owners),
        ("admin.users.list", 200, everyone),
        ("admin.users.list", 200, deactivated_empty),
        (
            "admin.users.list",
            200,
            json!({"ok": false, "error": "missing_scope", "needed": "admin.users:read"}),
        ),
    ])
    .await;
    let config = Config::fixture_for_team(
        workspace.clone(),
        "E0NORTHWIND",
        token_file(TOKEN),
        fake.slack.clone(),
    );
    as_route(&state, async {
        let extension = || Some(Extension(config.clone()));
        assert!(
            routes::start(
                State(state.clone()),
                extension(),
                priya.clone(),
                enterprise_choice(Some(1), true),
            )
            .await
            .map_err(|error| error.status())
            .unwrap()
            .authorization_url
            .is_none()
        );
        let ran = routes::run_now(State(state.clone()), extension(), priya.clone())
            .await
            .map_err(|error| error.status())
            .unwrap();
        let run = ran.0.latest_run.as_ref().unwrap();
        assert!(run.complete);
        // The organization's admins count: two holders over a limit of one.
        assert_eq!(run.checks.0[2].outcome.as_str(), "failed");
        let value = serde_json::to_value(&ran.0).unwrap();
        assert_eq!(value["connection"]["teamId"], "T0NORTHWIND");
        let targets: Vec<String> = sqlx::query_scalar(
            "SELECT DISTINCT target_id FROM connector_check_records
             WHERE workspace_id = $1 AND provider = 'slack'",
        )
        .bind(&workspace)
        .fetch_all(&pool)
        .await
        .unwrap();
        assert_eq!(targets, ["T0NORTHWIND"]);
        let read: Vec<String> =
            sqlx::query_scalar("SELECT team_id FROM slack_runs WHERE workspace_id = $1")
                .bind(&workspace)
                .fetch_all(&pool)
                .await
                .unwrap();
        assert_eq!(read, ["T0NORTHWIND"]);

        // A refused admin listing leaves the run incomplete and the connection not verified.
        let ran = routes::run_now(State(state.clone()), extension(), priya.clone())
            .await
            .map_err(|error| error.status())
            .unwrap();
        assert!(!ran.0.latest_run.as_ref().unwrap().complete);
        assert_ne!(serde_json::to_value(&ran.0).unwrap()["health"], "verified");
    })
    .await;
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn a_reconnect_with_another_token_revokes_the_earlier_one() {
    let pool = database().await;
    let state = state(&pool);
    let workspace = access::random_token().unwrap();
    let priya = session(&pool, &workspace, "priya", Role::Operator).await;
    let fake = FakeSlack::start(vec![
        auth_test("T0NORTHWIND"),
        auth_test("T0NORTHWIND"),
        auth_test("T0NORTHWIND"),
        ("auth.revoke", 200, json!({"ok": true, "revoked": true})),
    ])
    .await;
    let first = Config::fixture(workspace.clone(), token_file(TOKEN), fake.slack.clone());
    let second = Config::fixture(
        workspace.clone(),
        token_file(OTHER_TOKEN),
        fake.slack.clone(),
    );
    as_route(&state, async {
        for config in [&first, &second, &second] {
            assert!(
                routes::start(
                    State(state.clone()),
                    Some(Extension(config.clone())),
                    priya.clone(),
                    choice(Some(5)),
                )
                .await
                .map_err(|error| error.status())
                .unwrap()
                .authorization_url
                .is_none()
            );
        }
    })
    .await;
    // Only the change of token withdrew the earlier one; the same token again revokes nothing.
    assert_eq!(fake.count("auth.revoke"), 1);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn a_reconnect_keeps_a_running_runs_lease_and_that_run_records_nothing() {
    let pool = database().await;
    let state = state(&pool);
    let workspace = access::random_token().unwrap();
    let priya = session(&pool, &workspace, "priya", Role::Operator).await;
    let (fake, hold) = FakeSlack::holding(
        vec![
            auth_test("T0NORTHWIND"),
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
        ],
        "users.list",
    )
    .await;
    let config = Config::fixture(workspace.clone(), token_file(TOKEN), fake.slack.clone());
    let connect = || {
        as_route(
            &state,
            routes::start(
                State(state.clone()),
                Some(Extension(config.clone())),
                priya.clone(),
                choice(Some(5)),
            ),
        )
    };
    assert!(
        connect()
            .await
            .map_err(|error| error.status())
            .unwrap()
            .authorization_url
            .is_none()
    );
    let run = tokio::spawn({
        let (pool, config) = (pool.clone(), config.clone());
        async move { schedule::run_once(&pool, &config).await }
    });
    // The scheduled run holds its lease while it reads Slack.
    hold.reached.notified().await;
    let mut connection = pool.acquire().await.unwrap();
    assert_eq!(
        store::claim_due(&mut connection, &workspace).await.unwrap(),
        None
    );
    assert!(
        connect()
            .await
            .map_err(|error| error.status())
            .unwrap()
            .authorization_url
            .is_none()
    );
    // The reconnect keeps that lease, so no second scheduled run starts beside it.
    assert_eq!(
        store::claim_due(&mut connection, &workspace).await.unwrap(),
        None
    );
    drop(connection);
    hold.release.notify_one();
    // The run read the earlier connection, so it records nothing under the new one.
    assert_eq!(run.await.unwrap(), Err(schedule::RunError::NotConnected));
    assert_eq!(count(&pool, RUNS, &workspace).await, 0);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn an_expired_lease_is_claimed_again_and_a_late_release_keeps_the_new_one() {
    let pool = database().await;
    let state = state(&pool);
    let workspace = access::random_token().unwrap();
    let priya = session(&pool, &workspace, "priya", Role::Operator).await;
    let fake = FakeSlack::start(vec![auth_test("T0NORTHWIND")]).await;
    let config = Config::fixture(workspace.clone(), token_file(TOKEN), fake.slack.clone());
    let started = as_route(
        &state,
        routes::start(
            State(state.clone()),
            Some(Extension(config)),
            priya,
            choice(Some(5)),
        ),
    )
    .await
    .map_err(|error| error.status())
    .unwrap();
    assert!(started.authorization_url.is_none());
    let mut connection = pool.acquire().await.unwrap();
    let first = store::claim_due(&mut connection, &workspace)
        .await
        .unwrap()
        .unwrap();
    // The server stops inside the run. Later the next due time passes, and the lease still
    // blocks the schedule.
    let due_again =
        "UPDATE slack_connections SET next_due_at = statement_timestamp() - interval '1 second'
                     WHERE workspace_id = $1";
    sqlx::query(due_again)
        .bind(&workspace)
        .execute(&pool)
        .await
        .unwrap();
    assert_eq!(
        store::claim_due(&mut connection, &workspace).await.unwrap(),
        None
    );
    // Once the lease has expired, the next claim takes the run over.
    sqlx::query(
        "UPDATE slack_connections SET lease_until = statement_timestamp() - interval '1 second'
         WHERE workspace_id = $1",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();
    let second = store::claim_due(&mut connection, &workspace)
        .await
        .unwrap()
        .expect("an expired lease must not block the schedule");
    // The cut-off run's late release ends its own lease only, not the new run's.
    store::release(&mut connection, &workspace, first)
        .await
        .unwrap();
    sqlx::query(due_again)
        .bind(&workspace)
        .execute(&pool)
        .await
        .unwrap();
    assert_eq!(
        store::claim_due(&mut connection, &workspace).await.unwrap(),
        None
    );
    store::release(&mut connection, &workspace, second)
        .await
        .unwrap();
    assert!(
        store::claim_due(&mut connection, &workspace)
            .await
            .unwrap()
            .is_some()
    );
}

fn slack_app(pool: &PgPool, config: Arc<Config>) -> Router {
    crate::app(state(pool), Path::new("/nonexistent")).layer(Extension(config))
}

async fn send_raw(
    app: &Router,
    method: Method,
    path: &str,
    headers: &HeaderMap,
    body: Option<Value>,
) -> (StatusCode, HeaderMap, Vec<u8>) {
    let mut builder = Request::builder()
        .method(method)
        .uri(path)
        .header(header::COOKIE, headers[header::COOKIE].clone())
        .header(header::ORIGIN, headers[header::ORIGIN].clone());
    let body = match body {
        Some(value) => {
            builder = builder.header(header::CONTENT_TYPE, "application/json");
            Body::from(value.to_string())
        }
        None => Body::empty(),
    };
    let response = app
        .clone()
        .oneshot(builder.body(body).unwrap())
        .await
        .unwrap();
    let status = response.status();
    let response_headers = response.headers().clone();
    let bytes = to_bytes(response.into_body(), 1 << 20).await.unwrap();
    (status, response_headers, bytes.to_vec())
}

async fn send_json(
    app: &Router,
    method: Method,
    path: &str,
    headers: &HeaderMap,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let (status, _, bytes) = send_raw(app, method, path, headers, body).await;
    let body = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, body)
}

fn roster_person(id: &str, email: Option<&str>, end_date: Option<NaiveDate>) -> Person {
    let status = if end_date.is_some() {
        Status::Leaver
    } else {
        Status::Active
    };
    Person {
        id: id.to_owned(),
        status,
        source_status: if end_date.is_some() {
            "TERMINATED".to_owned()
        } else {
            "ACTIVE".to_owned()
        },
        start_date: Some(Utc::now().date_naive() - Days::new(365)),
        end_date,
        work_email: email.map(str::to_owned),
        manager_id: None,
        department: None,
        title: None,
        sources: Vec::new(),
        country: None,
        candidate_id: None,
        screening: None,
    }
}

async fn record_hr_roster(
    pool: &PgPool,
    workspace: &str,
    as_of: chrono::DateTime<Utc>,
    complete: bool,
    people: Vec<Person>,
) {
    let mut connection = pool.acquire().await.unwrap();
    hr_roster::record(
        &mut connection,
        workspace,
        Provider::Rippling,
        &Roster {
            as_of,
            complete,
            people,
            sources: Vec::new(),
            conflicts: Vec::new(),
        },
    )
    .await
    .unwrap();
}

async fn latest_leaver_check(pool: &PgPool, workspace: &str) -> (String, String, Value) {
    sqlx::query_as::<_, (String, String, sqlx::types::Json<Value>)>(
        "SELECT record.check_id, checks.status::text, record.record
         FROM connector_check_records record
         JOIN checks ON checks.workspace_id = record.workspace_id AND checks.id = record.check_id
         WHERE record.workspace_id = $1 AND record.rule_id = $2
         ORDER BY checks.checked_at DESC, record.check_id DESC LIMIT 1",
    )
    .bind(workspace)
    .bind(LEAVERS_DEACTIVATED.id)
    .fetch_one(pool)
    .await
    .map(|(id, outcome, record)| (id, outcome, record.0))
    .unwrap()
}

fn leaver_label<'a>(record: &'a Value, id: &str) -> &'a str {
    record["observations"]
        .as_array()
        .unwrap()
        .iter()
        .find(|fact| {
            fact["key"].as_str().is_some_and(|key| {
                key.strip_prefix("who-left-")
                    .and_then(|rest| rest.split_once('-'))
                    .is_some_and(|(_, person)| person == id)
            })
        })
        .unwrap_or_else(|| panic!("no {id} in {record}"))["label"]
        .as_str()
        .unwrap()
}

async fn export_and_replay(
    app: &Router,
    workspace: &str,
    headers: &HeaderMap,
    check_id: &str,
) -> (portable::Verification, Vec<u8>) {
    let (status, response_headers, bytes) = send_raw(
        app,
        Method::POST,
        &format!("/api/checks/{check_id}/connector-record"),
        headers,
        Some(json!({ "workspaceId": workspace })),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "{}",
        String::from_utf8_lossy(&bytes)
    );
    let digest = response_headers["x-content-sha256"].to_str().unwrap();
    let verified = portable::verify_judged(
        bytes.as_slice(),
        digest,
        test_catalog::replayable_rules(),
        &test_catalog::replay_judges(),
    )
    .unwrap();
    (verified, bytes)
}

async fn slack_leavers_cover(app: &Router, headers: &HeaderMap) -> bool {
    let (status, view) =
        send_json(app, Method::GET, "/api/connector-coverage", headers, None).await;
    assert_eq!(status, StatusCode::OK, "{view}");
    view["connectors"]
        .as_array()
        .unwrap()
        .iter()
        .flat_map(|connector| connector["tests"].as_array().unwrap())
        .find(|test| test["ruleId"] == LEAVERS_DEACTIVATED.id)
        .unwrap()["covers"]
        == true
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn the_slack_leaver_check_runs_on_hr_roster_pins_to_leavers_control_and_replays_offline() {
    let pool = database().await;
    let workspace = access::random_token().unwrap();
    let operator = session(&pool, &workspace, "priya", Role::Operator).await;

    let members_page = || {
        let mut cleo = member("U0CLEO", "Cleo Patel", "member", Some(false));
        cleo["deleted"] = json!(true);
        (
            "users.list",
            200,
            page(
                vec![
                    member("U0PRIYA", "Priya Shah", "owner", Some(true)),
                    cleo,
                    member("U0MARCUS", "Marcus Lee", "member", Some(true)),
                    member("U0DANA", "Dana Ross", "member", Some(true)),
                ],
                "",
            ),
        )
    };
    let fake = FakeSlack::start(vec![
        auth_test("T0NORTHWIND"),
        auth_test("T0NORTHWIND"),
        members_page(),
        auth_test("T0NORTHWIND"),
        members_page(),
        auth_test("T0NORTHWIND"),
        members_page(),
        auth_test("T0NORTHWIND"),
        members_page(),
    ])
    .await;
    let config = Config::fixture(workspace.clone(), token_file(TOKEN), fake.slack.clone());
    let app = slack_app(&pool, config);

    // Connect Slack through the real router.
    let (status, body) = send_json(
        &app,
        Method::POST,
        "/api/connectors/slack/start",
        &operator,
        Some(json!({"intervalHours": 24, "maxOwnersAndAdmins": 5})),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");

    // 1. Without an HR roster: insufficient evidence, never a pass, and replays offline.
    let (status, run_body) = send_json(
        &app,
        Method::POST,
        "/api/connectors/slack/run",
        &operator,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{run_body}");
    assert!(!run_body.to_string().contains(TOKEN));
    let (check_id, outcome, record) = latest_leaver_check(&pool, &workspace).await;
    assert_eq!(outcome, "insufficient_evidence");
    assert_eq!(record["coverage"]["reasons"], json!(["source_unavailable"]));
    let (verified, bytes) = export_and_replay(&app, &workspace, &operator, &check_id).await;
    assert_eq!(verified.outcome, Outcome::InsufficientEvidence);
    assert!(!String::from_utf8_lossy(&bytes).contains(TOKEN));

    // 2. Record HR roster (deactivated, active past 14d, active inside 14d, no matching user,
    //    active employee). With grace days unset, Marcus & Dana wait on the setting -> partial.
    let today = Utc::now().date_naive();
    let roster = vec![
        roster_person("w-priya", Some("priya.shah@northwind.example"), None),
        roster_person(
            "w-cleo",
            Some("cleo.patel@northwind.example"),
            Some(today - Days::new(30)),
        ),
        roster_person(
            "w-marcus",
            Some("Marcus.Lee@Northwind.example"),
            Some(today - Days::new(30)),
        ),
        roster_person(
            "w-dana",
            Some("dana.ross@northwind.example"),
            Some(today - Days::new(5)),
        ),
        roster_person(
            "w-gone",
            Some("gone@northwind.example"),
            Some(today - Days::new(30)),
        ),
    ];
    record_hr_roster(&pool, &workspace, Utc::now(), true, roster).await;

    let (status, _) = send_json(
        &app,
        Method::POST,
        "/api/connectors/slack/run",
        &operator,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (check_id, outcome, record) = latest_leaver_check(&pool, &workspace).await;
    assert_eq!(outcome, "insufficient_evidence");
    assert_eq!(record["coverage"]["state"], "partial");
    assert_eq!(leaver_label(&record, "w-cleo"), "Account deactivated");
    assert_eq!(leaver_label(&record, "w-marcus"), "Undecided");
    assert_eq!(leaver_label(&record, "w-gone"), "No account");
    let (verified, _) = export_and_replay(&app, &workspace, &operator, &check_id).await;
    assert_eq!(verified.outcome, Outcome::InsufficientEvidence);
    assert!(!slack_leavers_cover(&app, &operator).await);

    // 3. Set grace days to 60 via test settings: Marcus and Dana are inside grace days -> pass.
    let settings_path = "/api/test-catalog/slack.leavers-deactivated/settings/leaver_grace_days";
    let (status, body) = send_json(
        &app,
        Method::PUT,
        settings_path,
        &operator,
        Some(json!({"state": "operator", "value": {"kind": "days", "days": 60}})),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (status, _) = send_json(
        &app,
        Method::POST,
        "/api/connectors/slack/run",
        &operator,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (check_id, outcome, record) = latest_leaver_check(&pool, &workspace).await;
    assert_eq!(outcome, "passed");
    assert_eq!(record["coverage"]["state"], "complete");
    assert_eq!(leaver_label(&record, "w-marcus"), "Not due yet");
    assert_eq!(leaver_label(&record, "w-dana"), "Not due yet");
    assert_eq!(leaver_label(&record, "w-cleo"), "Account deactivated");
    assert_eq!(leaver_label(&record, "w-gone"), "No account");
    let (verified, _) = export_and_replay(&app, &workspace, &operator, &check_id).await;
    assert_eq!(verified.outcome, Outcome::Passed);
    assert!(slack_leavers_cover(&app, &operator).await);

    // 4. Lower grace days to 14: Marcus (30 days) fails, Dana (5 days) stays not due yet.
    let (status, body) = send_json(
        &app,
        Method::PUT,
        settings_path,
        &operator,
        Some(json!({"state": "operator", "value": {"kind": "days", "days": 14}})),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (status, _) = send_json(
        &app,
        Method::POST,
        "/api/connectors/slack/run",
        &operator,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (failed_check, outcome, record) = latest_leaver_check(&pool, &workspace).await;
    assert_eq!(outcome, "failed");
    assert_eq!(leaver_label(&record, "w-marcus"), "Account still active");
    assert_eq!(leaver_label(&record, "w-dana"), "Not due yet");
    assert_eq!(leaver_label(&record, "w-cleo"), "Account deactivated");
    assert_eq!(leaver_label(&record, "w-gone"), "No account");
    assert!(!record.to_string().contains(TOKEN));

    // 5. Adopt the leavers-and-movers starter control, pin the check to it, and replay offline.
    let (status, body) = send_json(
        &app,
        Method::POST,
        "/api/framework-packs/shipped/aicpa-soc2-security/2017/activation",
        &operator,
        Some(json!({
            "workspaceId": workspace, "memberId": "priya",
            "requestId": "activate-soc2", "active": true,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let shipped = library::require_valid().unwrap();
    let (status, adopted) = send_json(
        &app,
        Method::POST,
        "/api/starter-controls/adoptions",
        &operator,
        Some(json!({
            "workspaceId": workspace, "memberId": "priya", "requestId": "adopt-leavers",
            "libraryVersion": shipped.version,
            "packs": [{"framework": "aicpa-soc2-security", "edition": "2017"}],
            "entryIds": ["leavers-and-movers"],
            "ownerMemberId": "priya",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{adopted}");
    let control_id = adopted["adoption"]["created"]
        .as_array()
        .unwrap()
        .iter()
        .find(|item| item["entryId"] == "leavers-and-movers")
        .unwrap()["controlId"]
        .as_str()
        .unwrap()
        .to_owned();
    let (status, review) = send_json(
        &app,
        Method::GET,
        &format!("/api/checks/{failed_check}/review"),
        &operator,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{review}");
    let digest = review["evidenceRevisionDigest"].as_str().unwrap();
    let (status, pinned) = send_json(
        &app,
        Method::POST,
        &format!("/api/controls/{control_id}/evidence-links"),
        &operator,
        Some(json!({
            "workspaceId": workspace, "memberId": "priya", "expectedRevision": 1,
            "checkId": failed_check, "evidenceRevisionDigest": digest,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{pinned}");
    assert_eq!(pinned["link"]["result"], "failed");

    let (verified, bytes) = export_and_replay(&app, &workspace, &operator, &failed_check).await;
    assert_eq!(verified.outcome, Outcome::Failed);
    assert!(!String::from_utf8_lossy(&bytes).contains(TOKEN));
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn slack_leaver_failure_boundaries_cover_scope_non_admin_and_cut_short_listing() {
    let pool = database().await;
    let workspace = access::random_token().unwrap();
    let operator = session(&pool, &workspace, "priya", Role::Operator).await;
    let today = Utc::now().date_naive();
    record_hr_roster(
        &pool,
        &workspace,
        Utc::now(),
        true,
        vec![
            roster_person("w-priya", Some("priya.shah@northwind.example"), None),
            roster_person(
                "w-cleo",
                Some("cleo.patel@northwind.example"),
                Some(today - Days::new(30)),
            ),
            roster_person(
                "w-gone",
                Some("gone@northwind.example"),
                Some(today - Days::new(30)),
            ),
        ],
    )
    .await;

    let mut cleo = member("U0CLEO", "Cleo Patel", "member", Some(false));
    cleo["deleted"] = json!(true);
    let mut no_email_priya = member("U0PRIYA", "Priya Shah", "owner", Some(true));
    no_email_priya.as_object_mut().unwrap().remove("profile");

    let enterprise_auth = (
        "auth.test",
        200,
        json!({
            "ok": true, "team": "Northwind", "team_id": "T0NORTHWIND",
            "user_id": "U0PRIYA", "user": "priya", "enterprise_id": "E0NORTHWIND",
            "x_oauth_scopes": "users:read,users:read.email,admin.users:read",
        }),
    );
    let missing_email_auth = (
        "auth.test",
        200,
        json!({
            "ok": true, "team": "Northwind", "team_id": "T0NORTHWIND",
            "user_id": "U0PRIYA", "user": "priya", "enterprise_id": "E0NORTHWIND",
            "x_oauth_scopes": "users:read,admin.users:read",
        }),
    );
    let admin_ok = json!({
        "ok": true,
        "users": [
            {"id": "U0PRIYA", "email": "priya.shah@northwind.example", "is_active": true, "has_2fa": true, "has_sso": false},
        ],
        "response_metadata": {"next_cursor": ""},
    });
    let deactivated_ok = json!({
        "ok": true,
        "users": [
            {"id": "U0CLEO", "email": "cleo.patel@northwind.example", "is_active": false, "deactivated_ts": 1_762_387_200, "has_2fa": false, "has_sso": false},
        ],
        "response_metadata": {"next_cursor": ""},
    });
    let admins_ok = json!({
        "ok": true,
        "users": [{"id": "U0PRIYA", "is_active": true, "has_2fa": true, "has_sso": false}],
        "response_metadata": {"next_cursor": ""},
    });

    let fake = FakeSlack::start(vec![
        // Connect (Enterprise org install).
        enterprise_auth.clone(),
        // Run 1: missing users:read.email scope (no profile.email).
        missing_email_auth,
        ("users.list", 200, page(vec![no_email_priya], "")),
        ("admin.users.list", 200, admin_ok.clone()),
        ("admin.users.list", 200, deactivated_ok.clone()),
        ("admin.users.list", 200, admins_ok.clone()),
        // Run 2: Enterprise org install with all scopes -> passes with deactivated_ts.
        enterprise_auth.clone(),
        (
            "users.list",
            200,
            page(
                vec![
                    member("U0PRIYA", "Priya Shah", "owner", Some(true)),
                    cleo.clone(),
                ],
                "",
            ),
        ),
        ("admin.users.list", 200, admin_ok),
        ("admin.users.list", 200, deactivated_ok.clone()),
        ("admin.users.list", 200, admins_ok.clone()),
        // Run 3: non-admin token refused by admin.users.list (`not_an_admin`).
        enterprise_auth.clone(),
        (
            "users.list",
            200,
            page(
                vec![member("U0PRIYA", "Priya Shah", "owner", Some(true)), cleo],
                "",
            ),
        ),
        (
            "admin.users.list",
            200,
            json!({"ok": false, "error": "not_an_admin"}),
        ),
        (
            "admin.users.list",
            200,
            json!({"ok": false, "error": "not_an_admin"}),
        ),
        (
            "admin.users.list",
            200,
            json!({"ok": false, "error": "not_an_admin"}),
        ),
        // Run 4: users.list cut short on page 2 by rate limit.
        enterprise_auth,
        (
            "users.list",
            200,
            page(
                vec![member("U0PRIYA", "Priya Shah", "owner", Some(true))],
                "page2",
            ),
        ),
        (
            "users.list",
            429,
            json!({"ok": false, "error": "ratelimited"}),
        ),
        ("admin.users.list", 200, admins_ok.clone()),
        ("admin.users.list", 200, deactivated_ok),
        ("admin.users.list", 200, admins_ok),
    ])
    .await;
    let config = Config::fixture_for_team(
        workspace.clone(),
        "E0NORTHWIND",
        token_file(TOKEN),
        fake.slack.clone(),
    );
    let app = slack_app(&pool, config);

    let (status, body) = send_json(
        &app,
        Method::PUT,
        "/api/test-catalog/slack.leavers-deactivated/settings/leaver_grace_days",
        &operator,
        Some(json!({"state": "operator", "value": {"kind": "days", "days": 14}})),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");

    let (status, body) = send_json(
        &app,
        Method::POST,
        "/api/connectors/slack/start",
        &operator,
        Some(json!({"intervalHours": 24, "maxOwnersAndAdmins": 5, "enterpriseInstall": true})),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");

    // Run 1: missing users:read.email -> insufficient evidence naming users:read.email.
    let (status, _) = send_json(
        &app,
        Method::POST,
        "/api/connectors/slack/run",
        &operator,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (check_id, outcome, record) = latest_leaver_check(&pool, &workspace).await;
    assert_eq!(outcome, "insufficient_evidence");
    assert_eq!(record["coverage"]["reasons"], json!(["missing_permission"]));
    assert!(record.to_string().contains(USERS_READ_EMAIL));
    assert_eq!(
        export_and_replay(&app, &workspace, &operator, &check_id)
            .await
            .0
            .outcome,
        Outcome::InsufficientEvidence
    );

    // Run 2: Enterprise path with all scopes -> passes and records is_active + deactivated_ts.
    let (status, _) = send_json(
        &app,
        Method::POST,
        "/api/connectors/slack/run",
        &operator,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (check_id, outcome, record) = latest_leaver_check(&pool, &workspace).await;
    assert_eq!(outcome, "passed");
    assert!(record.to_string().contains("is_active: false"));
    assert!(record.to_string().contains("deactivated_ts 1762387200"));
    assert_eq!(
        export_and_replay(&app, &workspace, &operator, &check_id)
            .await
            .0
            .outcome,
        Outcome::Passed
    );

    // Run 3: non-admin token on Enterprise -> insufficient evidence naming admin.users:read.
    let (status, _) = send_json(
        &app,
        Method::POST,
        "/api/connectors/slack/run",
        &operator,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (check_id, outcome, record) = latest_leaver_check(&pool, &workspace).await;
    assert_eq!(outcome, "insufficient_evidence");
    assert_eq!(record["coverage"]["reasons"], json!(["missing_permission"]));
    assert!(record.to_string().contains(ADMIN_USERS_READ));
    assert_eq!(
        export_and_replay(&app, &workspace, &operator, &check_id)
            .await
            .0
            .outcome,
        Outcome::InsufficientEvidence
    );

    // Run 4: listing cut short on page 2 -> insufficient evidence with partial rate_limit.
    let (status, _) = send_json(
        &app,
        Method::POST,
        "/api/connectors/slack/run",
        &operator,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (check_id, outcome, record) = latest_leaver_check(&pool, &workspace).await;
    assert_eq!(outcome, "insufficient_evidence");
    assert_eq!(record["coverage"]["state"], "partial");
    assert_eq!(record["coverage"]["reasons"], json!(["rate_limit"]));
    assert_eq!(
        export_and_replay(&app, &workspace, &operator, &check_id)
            .await
            .0
            .outcome,
        Outcome::InsufficientEvidence
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn slack_leaver_permission_and_cross_workspace_boundaries_are_enforced() {
    let pool = database().await;
    let workspace = access::random_token().unwrap();
    let other_workspace = access::random_token().unwrap();
    let operator = session(&pool, &workspace, "priya", Role::Operator).await;
    let other_operator = session(&pool, &other_workspace, "other", Role::Operator).await;

    let members_page = || {
        (
            "users.list",
            200,
            page(
                vec![
                    member("U0PRIYA", "Priya Shah", "owner", Some(true)),
                    member("U0MARCUS", "Marcus Lee", "member", Some(true)),
                ],
                "",
            ),
        )
    };
    let fake = FakeSlack::start(vec![
        auth_test("T0NORTHWIND"),
        auth_test("T0NORTHWIND"),
        members_page(),
        auth_test("T0NORTHWIND"),
        members_page(),
    ])
    .await;
    let config = Config::fixture(workspace.clone(), token_file(TOKEN), fake.slack.clone());
    let app = slack_app(&pool, config);

    let (status, _) = send_json(
        &app,
        Method::POST,
        "/api/connectors/slack/start",
        &operator,
        Some(json!({"intervalHours": 24, "maxOwnersAndAdmins": 5})),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, _) = send_json(
        &app,
        Method::PUT,
        "/api/test-catalog/slack.leavers-deactivated/settings/leaver_grace_days",
        &operator,
        Some(json!({"state": "operator", "value": {"kind": "days", "days": 14}})),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // Non-operator roles get 403 on both Slack runs and leaver test settings.
    for (member_id, role) in [
        ("amara", Role::Reviewer),
        ("marcus", Role::Tester),
        ("li", Role::Participant),
    ] {
        let headers = session(&pool, &workspace, member_id, role).await;
        let (run_status, run_body) = send_json(
            &app,
            Method::POST,
            "/api/connectors/slack/run",
            &headers,
            None,
        )
        .await;
        assert_eq!(run_status, crate::route_guard::WRONG_ROLE, "{run_body}");
        assert_eq!(run_body["error"], "role_not_allowed");

        let (setting_status, setting_body) = send_json(
            &app,
            Method::PUT,
            "/api/test-catalog/slack.leavers-deactivated/settings/leaver_grace_days",
            &headers,
            Some(json!({"state": "operator", "value": {"kind": "days", "days": 7}})),
        )
        .await;
        assert_eq!(
            setting_status,
            crate::route_guard::WRONG_ROLE,
            "{setting_body}"
        );
        assert_eq!(setting_body["error"], "role_not_allowed");
    }

    // Another workspace records a newer roster naming marcus.lee@northwind.example as a leaver:
    // this workspace must never read it.
    let left = Some(Utc::now().date_naive() - Days::new(30));
    record_hr_roster(
        &pool,
        &other_workspace,
        Utc::now(),
        true,
        vec![roster_person(
            "w-other",
            Some("marcus.lee@northwind.example"),
            left,
        )],
    )
    .await;

    let (status, _) = send_json(
        &app,
        Method::POST,
        "/api/connectors/slack/run",
        &operator,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (_, outcome, record) = latest_leaver_check(&pool, &workspace).await;
    assert_eq!(outcome, "insufficient_evidence");
    assert!(!record.to_string().contains("marcus.lee@northwind.example"));

    // Record this workspace's own roster (older than other_workspace's) and run again.
    record_hr_roster(
        &pool,
        &workspace,
        Utc::now() - Duration::hours(1),
        true,
        vec![roster_person(
            "w-own",
            Some("own-leaver@northwind.example"),
            left,
        )],
    )
    .await;
    let (status, _) = send_json(
        &app,
        Method::POST,
        "/api/connectors/slack/run",
        &operator,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (own_check, outcome, record) = latest_leaver_check(&pool, &workspace).await;
    assert_eq!(outcome, "passed");
    assert_eq!(leaver_label(&record, "w-own"), "No account");
    assert!(!record.to_string().contains(TOKEN));

    // Cross-workspace export of own_check answers 404 byte-identical to a missing check.
    let (foreign_status, _, foreign_bytes) = send_raw(
        &app,
        Method::POST,
        &format!("/api/checks/{own_check}/connector-record"),
        &other_operator,
        Some(json!({ "workspaceId": other_workspace })),
    )
    .await;
    let (missing_status, _, missing_bytes) = send_raw(
        &app,
        Method::POST,
        "/api/checks/nonexistent-check-id/connector-record",
        &other_operator,
        Some(json!({ "workspaceId": other_workspace })),
    )
    .await;
    assert_eq!(foreign_status, StatusCode::NOT_FOUND);
    assert_eq!(missing_status, StatusCode::NOT_FOUND);
    assert_eq!(foreign_bytes, missing_bytes);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn slack_leaver_check_composes_two_hr_rosters_and_reports_conflicts_end_to_end() {
    let pool = database().await;
    let workspace = access::random_token().unwrap();
    let operator = session(&pool, &workspace, "priya", Role::Operator).await;

    let members_page = || {
        let mut cleo = member("U0CLEO", "Cleo Patel", "member", Some(false));
        cleo["deleted"] = json!(true);
        let mut dana = member("U0DANA", "Dana Ross", "member", Some(false));
        dana["deleted"] = json!(true);
        (
            "users.list",
            200,
            page(
                vec![
                    member("U0PRIYA", "Priya Shah", "owner", Some(true)),
                    cleo,
                    dana,
                    member("U0MARCUS", "Marcus Lee", "member", Some(true)),
                ],
                "",
            ),
        )
    };
    let fake = FakeSlack::start(vec![
        auth_test("T0NORTHWIND"),
        auth_test("T0NORTHWIND"),
        members_page(),
        auth_test("T0NORTHWIND"),
        members_page(),
    ])
    .await;
    let config = Config::fixture(workspace.clone(), token_file(TOKEN), fake.slack.clone());
    let app = slack_app(&pool, config);

    let (status, body) = send_json(
        &app,
        Method::POST,
        "/api/connectors/slack/start",
        &operator,
        Some(json!({"intervalHours": 24, "maxOwnersAndAdmins": 5})),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");

    let (status, body) = send_json(
        &app,
        Method::PUT,
        "/api/test-catalog/slack.leavers-deactivated/settings/leaver_grace_days",
        &operator,
        Some(json!({"state": "operator", "value": {"kind": "days", "days": 14}})),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");

    // 1. Seed BambooHR + Deel: disjoint deactivated leavers + Marcus active in BambooHR and leaver
    //    in Deel (active overrides leaver) -> Passed with per-person source provenance.
    let now = Utc::now();
    let today = now.date_naive();
    {
        let mut conn = pool.acquire().await.unwrap();
        hr_roster::record(
            &mut conn,
            &workspace,
            Provider::Bamboohr,
            &Roster {
                as_of: now - Duration::minutes(10),
                complete: true,
                people: vec![
                    roster_person(
                        "b-cleo",
                        Some("cleo.patel@northwind.example"),
                        Some(today - Days::new(30)),
                    ),
                    roster_person("b-marcus", Some("marcus.lee@northwind.example"), None),
                ],
                sources: Vec::new(),
                conflicts: Vec::new(),
            },
        )
        .await
        .unwrap();
        hr_roster::record(
            &mut conn,
            &workspace,
            Provider::Deel,
            &Roster {
                as_of: now - Duration::minutes(15),
                complete: true,
                people: vec![
                    roster_person(
                        "d-dana",
                        Some("dana.ross@northwind.example"),
                        Some(today - Days::new(20)),
                    ),
                    roster_person(
                        "d-marcus",
                        Some("marcus.lee@northwind.example"),
                        Some(today - Days::new(40)),
                    ),
                ],
                sources: Vec::new(),
                conflicts: Vec::new(),
            },
        )
        .await
        .unwrap();
    }

    let (status, body) = send_json(
        &app,
        Method::POST,
        "/api/connectors/slack/run",
        &operator,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (passed_id, outcome, record) = latest_leaver_check(&pool, &workspace).await;
    assert_eq!(outcome, "passed", "{record}");
    let observations = record["observations"].as_array().unwrap();
    let roster_obs = observations
        .iter()
        .find(|obs| obs["key"] == "roster")
        .unwrap();
    assert!(
        roster_obs["detail"]
            .as_str()
            .unwrap()
            .contains("BambooHR and Deel"),
        "{roster_obs}"
    );
    let cleo_obs = observations
        .iter()
        .find(|obs| obs["key"].as_str().unwrap().ends_with("-bamboohr:b-cleo"))
        .unwrap();
    assert!(
        cleo_obs["source"].as_str().unwrap().contains("BambooHR"),
        "{cleo_obs}"
    );
    assert!(
        !cleo_obs["source"].as_str().unwrap().contains("Deel"),
        "{cleo_obs}"
    );
    let dana_obs = observations
        .iter()
        .find(|obs| obs["key"].as_str().unwrap().ends_with("-deel:d-dana"))
        .unwrap();
    assert!(
        dana_obs["source"].as_str().unwrap().contains("Deel"),
        "{dana_obs}"
    );
    assert!(
        !dana_obs["source"].as_str().unwrap().contains("BambooHR"),
        "{dana_obs}"
    );
    assert!(
        !observations.iter().any(|obs| {
            obs["detail"]
                .as_str()
                .unwrap_or_default()
                .contains("marcus.lee@northwind.example")
        }),
        "active-overrides-leaver person must not be flagged as a leaver"
    );
    let (verified, _) = export_and_replay(&app, &workspace, &operator, &passed_id).await;
    assert_eq!(verified.outcome, Outcome::Passed);

    // 2. Introduce a cross-source status conflict (Active vs NotStarted) -> InsufficientEvidence
    //    with `hr-roster-conflict-0` and matching offline replay.
    let later = now + Duration::minutes(5);
    {
        let mut conn = pool.acquire().await.unwrap();
        hr_roster::record(
            &mut conn,
            &workspace,
            Provider::Bamboohr,
            &Roster {
                as_of: later,
                complete: true,
                people: vec![
                    roster_person(
                        "b-cleo",
                        Some("cleo.patel@northwind.example"),
                        Some(today - Days::new(30)),
                    ),
                    roster_person("b-conf", Some("conflict.person@northwind.example"), None),
                ],
                sources: Vec::new(),
                conflicts: Vec::new(),
            },
        )
        .await
        .unwrap();
        hr_roster::record(
            &mut conn,
            &workspace,
            Provider::Deel,
            &Roster {
                as_of: later,
                complete: true,
                people: vec![
                    roster_person(
                        "d-dana",
                        Some("dana.ross@northwind.example"),
                        Some(today - Days::new(20)),
                    ),
                    Person {
                        status: Status::NotStarted,
                        source_status: "PENDING".to_owned(),
                        ..roster_person("d-conf", Some("conflict.person@northwind.example"), None)
                    },
                ],
                sources: Vec::new(),
                conflicts: Vec::new(),
            },
        )
        .await
        .unwrap();
    }

    let (status, body) = send_json(
        &app,
        Method::POST,
        "/api/connectors/slack/run",
        &operator,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (conflicted_id, outcome, record) = latest_leaver_check(&pool, &workspace).await;
    assert_eq!(outcome, "insufficient_evidence", "{record}");
    let conflict_obs = record["observations"]
        .as_array()
        .unwrap()
        .iter()
        .find(|obs| obs["key"] == "hr-roster-conflict-0")
        .expect("missing hr-roster-conflict-0 observation");
    assert_eq!(conflict_obs["label"], "Conflicting HR record");
    assert!(
        conflict_obs["detail"]
            .as_str()
            .unwrap()
            .contains("conflict.person@northwind.example"),
        "{conflict_obs}"
    );
    let (verified, _) = export_and_replay(&app, &workspace, &operator, &conflicted_id).await;
    assert_eq!(verified.outcome, Outcome::InsufficientEvidence);
}
