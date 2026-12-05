//! Database-backed route tests on a local stand-in for Slack.

use std::{future::Future, sync::Arc};

use axum::{
    Extension, Form, Json,
    extract::State,
    http::{HeaderMap, Method, StatusCode, header},
};
use serde_json::json;
use sqlx::PgPool;

use super::contract::{FakeSlack, member, page};
use crate::{
    AppState,
    access::{self, AccessPolicy, Role},
    slack_connector::{
        ClientSecret, Config, Install,
        client::{Slack, UserToken},
        routes::{self, Callback, ChoiceRequest},
        schedule, store,
    },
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
    let pool = PgPool::connect(
        &std::env::var("OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL").unwrap(),
    )
    .await
    .unwrap();
    open_compliance_migrations::MIGRATOR
        .run(&pool)
        .await
        .unwrap();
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
    json!({"ok": true, "app_id": "A1", "authed_user": {"id": "U0PRIYA", "scope": "users:read",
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
    .map_err(|error| error.0)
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
    sqlx::query_scalar(query)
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
    assert_eq!(refused.0, StatusCode::CONFLICT);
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
            for (status, _) in refusals {
                assert_eq!(status, crate::route_guard::WRONG_ROLE);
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
        assert_eq!(refused.0, StatusCode::NOT_FOUND);

        // The operator's install URL asks for the read scope only and is bound to the session.
        let operator = session(&pool, &workspace, "priya", Role::Operator).await;
        let started = routes::start(
            State(state.clone()),
            Some(Extension(config.clone())),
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
            .map_err(|error| error.0)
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
        .map_err(|error| error.0)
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
        assert_eq!(refused.0, StatusCode::CONFLICT);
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
        .map_err(|error| error.0)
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
        .map_err(|error| error.0)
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
    let fake = FakeSlack::start(vec![
        enterprise_auth_test("T0NORTHWIND"),
        enterprise_auth_test("T0NORTHWIND"),
        enterprise_auth_test("T0NORTHWIND"),
        users(),
        users(),
        ("admin.users.list", 200, everyone.clone()),
        ("admin.users.list", 200, admins_and_owners),
        ("admin.users.list", 200, everyone),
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
            .map_err(|error| error.0)
            .unwrap()
            .authorization_url
            .is_none()
        );
        let ran = routes::run_now(State(state.clone()), extension(), priya.clone())
            .await
            .map_err(|error| error.0)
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
            .map_err(|error| error.0)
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
                .map_err(|error| error.0)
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
            .map_err(|error| error.0)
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
            .map_err(|error| error.0)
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
    .map_err(|error| error.0)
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
