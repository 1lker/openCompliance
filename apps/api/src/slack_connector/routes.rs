//! Operator routes of the Slack connection: read it, install the app, verify, run now, change the
//! schedule and disconnect.

use std::sync::Arc;

use axum::{
    Extension, Form, Json,
    extract::{Query, State, rejection::JsonRejection},
    http::{HeaderMap, StatusCode, header},
    response::{Html, IntoResponse, Redirect, Response},
};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use super::{
    Config, Install,
    client::{self, Identity, UserToken},
    rules::{ADMIN_USERS_READ, Plan, REQUIRED_SCOPES, required_scopes},
    schedule::{self, RunError},
    store::{self, Choice, NewConnection, Run},
};
use crate::{
    ApiFailure, AppState, access, api_error,
    connector_contract::{
        Provider,
        health::{self, HealthState},
    },
    github_schedule_store::INTERVAL_HOURS,
    people::PersonRef,
};

/// Where the browser lands after an install.
const SCREEN: &str = "/slack";

fn hidden() -> ApiFailure {
    api_error(StatusCode::NOT_FOUND, "not_found")
}

fn invalid() -> ApiFailure {
    api_error(StatusCode::BAD_REQUEST, "invalid_slack_connection")
}

#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = SlackConnectionDetails)]
pub(crate) struct ConnectionDetails {
    team_id: String,
    team_name: String,
    plan: Plan,
    granted_scopes: Vec<String>,
    /// Scopes the shipped tests need that the token does not hold.
    missing_scopes: Vec<String>,
    /// Installed on the whole Enterprise organization with `admin.users:read`, so the two-factor
    /// tests can fail on real facts.
    enterprise_install: bool,
    /// The workspace is on Enterprise but was connected without `admin.users:read`: a reconnect
    /// through the Enterprise install lets the two-factor tests fail on real facts.
    enterprise_scope_missing: bool,
    /// The operator confirmed that the identity provider behind Slack SSO enforces MFA.
    sso_enforces_mfa: bool,
    interval_hours: i32,
    #[schema(required = true)]
    max_owners_and_admins: Option<i32>,
    next_run_at: DateTime<Utc>,
    connected_at: DateTime<Utc>,
    connected_by: PersonRef,
}

#[derive(Clone, Copy, Debug, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = SlackInstallMethod)]
pub(crate) enum InstallMethod {
    #[serde(rename = "oauth")]
    OAuth,
    TokenFile,
}

/// The Slack connection as the operator's screen shows it.
#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct SlackConnection {
    /// Whether this installation has a Slack connector for this workspace.
    pub(crate) configured: bool,
    #[schema(required = true)]
    install_method: Option<InstallMethod>,
    required_scopes: Vec<String>,
    #[schema(required = true)]
    pub(crate) connection: Option<ConnectionDetails>,
    #[schema(required = true)]
    pub(crate) latest_run: Option<Run>,
    /// Connection health, recorded separately from every test outcome.
    health: HealthState,
}

fn missing(granted: &[String], enterprise_install: bool) -> Vec<String> {
    required_scopes(enterprise_install)
        .iter()
        .filter(|scope| !granted.iter().any(|held| held == *scope))
        .map(|scope| (*scope).to_owned())
        .collect()
}

async fn view(
    connection: &mut sqlx::PgConnection,
    config: Option<&Config>,
    workspace: &str,
) -> Result<SlackConnection, ApiFailure> {
    let config = config.filter(|config| config.workspace() == workspace);
    let stored = store::connection(connection, workspace, false)
        .await
        .map_err(access::unavailable)?;
    let latest_run = store::latest_run(connection, workspace)
        .await
        .map_err(access::unavailable)?;
    let health = health::current(connection, workspace, Provider::Slack)
        .await
        .map_err(access::unavailable)?;
    Ok(SlackConnection {
        configured: config.is_some(),
        install_method: config.map(|config| match config.install() {
            Install::OAuth { .. } => InstallMethod::OAuth,
            Install::TokenFile(_) => InstallMethod::TokenFile,
        }),
        required_scopes: REQUIRED_SCOPES
            .iter()
            .map(|scope| (*scope).to_owned())
            .collect(),
        connection: stored
            .filter(|_| config.is_some())
            .map(|stored| ConnectionDetails {
                missing_scopes: missing(&stored.granted_scopes, stored.enterprise_install),
                enterprise_scope_missing: stored.plan == Plan::Enterprise.as_str()
                    && !stored
                        .granted_scopes
                        .iter()
                        .any(|scope| scope == ADMIN_USERS_READ),
                enterprise_install: stored.enterprise_install,
                sso_enforces_mfa: stored.sso_enforces_mfa,
                plan: Plan::parse(&stored.plan).unwrap_or(Plan::NotEnterprise),
                team_id: stored.team_id,
                team_name: stored.team_name,
                granted_scopes: stored.granted_scopes,
                interval_hours: stored.interval_hours,
                max_owners_and_admins: stored.max_owners_and_admins,
                next_run_at: stored.next_due_at,
                connected_at: stored.connected_at,
                connected_by: stored.connected_by.0,
            }),
        latest_run: latest_run.filter(|_| config.is_some()),
        health,
    })
}

/// The operator of the configured workspace, inside a transaction, and the configuration.
async fn operator(
    state: &AppState,
    config: Option<Extension<Arc<Config>>>,
    headers: &HeaderMap,
) -> Result<
    (
        sqlx::Transaction<'static, sqlx::Postgres>,
        access::Member,
        Arc<Config>,
    ),
    ApiFailure,
> {
    state.access.require_private_mode()?;
    state.access.require_origin(headers)?;
    let (tx, member) = access::workspace_operator(state, headers).await?;
    let config = config
        .map(|Extension(config)| config)
        .filter(|config| config.workspace() == member.workspace_id)
        .ok_or_else(hidden)?;
    Ok((tx, member, config))
}

#[utoipa::path(get, path = "/api/connectors/slack", operation_id = "readSlackConnection",
    responses(
        (status = 200, description = "The Slack connection, its latest run and its health", body = SlackConnection),
        (status = 401, description = "Sign-in required"),
        (status = 403, description = "Operator access required"),
        (status = 404, description = "Unavailable in the public demo")))]
pub(crate) async fn read(
    State(state): State<AppState>,
    config: Option<Extension<Arc<Config>>>,
    headers: HeaderMap,
) -> Result<Json<SlackConnection>, ApiFailure> {
    state.access.require_private_mode()?;
    let (mut tx, member) = access::workspace_operator(&state, &headers).await?;
    let response = view(
        &mut tx,
        config.as_deref().map(Arc::as_ref),
        &member.workspace_id,
    )
    .await?;
    tx.commit().await.map_err(access::unavailable)?;
    Ok(Json(response))
}

/// The schedule and limit an operator sets when connecting or later.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = SlackScheduleRequest)]
pub(crate) struct ChoiceRequest {
    interval_hours: i32,
    /// Largest number of active owners plus admins accepted; Slack states no number.
    max_owners_and_admins: Option<i32>,
    /// When connecting: the workspace belongs to a Slack Enterprise organization, so the app is
    /// installed on the whole organization and also asks for `admin.users:read`. A schedule
    /// change keeps the install as it is.
    #[serde(default)]
    enterprise_install: bool,
    /// The identity provider behind Slack SSO enforces multi-factor authentication, so SSO
    /// sign-in counts for the two-factor tests on the Enterprise path.
    #[serde(default)]
    sso_enforces_mfa: bool,
}

impl ChoiceRequest {
    fn choice(&self) -> Result<Choice, ApiFailure> {
        // The same interval bounds as the GitHub schedule.
        if !INTERVAL_HOURS.contains(&self.interval_hours)
            || self.max_owners_and_admins.is_some_and(|limit| limit < 0)
        {
            return Err(api_error(StatusCode::BAD_REQUEST, "invalid_slack_schedule"));
        }
        Ok(Choice {
            interval_hours: self.interval_hours,
            max_owners_and_admins: self.max_owners_and_admins,
            enterprise_install: self.enterprise_install,
            sso_enforces_mfa: self.sso_enforces_mfa,
        })
    }
}

#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct SlackInstallStart {
    /// Where to approve the install in Slack; null when the token came from the token file and
    /// the connection is already stored.
    #[schema(required = true)]
    pub(crate) authorization_url: Option<String>,
}

fn refused(error: client::SlackError) -> ApiFailure {
    match error {
        client::SlackError::Authentication | client::SlackError::MissingScope => {
            api_error(StatusCode::CONFLICT, "slack_token_refused")
        }
        _ => api_error(StatusCode::BAD_GATEWAY, "slack_unavailable"),
    }
}

/// The team the token belongs to, when it is the expected one.
async fn expected_identity(config: &Config, token: &UserToken) -> Result<Identity, ApiFailure> {
    let identity = config.slack.identify(token).await.map_err(refused)?;
    let expected = config.team_id();
    if identity.team_id != expected && identity.enterprise_id.as_deref() != Some(expected) {
        return Err(api_error(StatusCode::CONFLICT, "slack_team_mismatch"));
    }
    Ok(identity)
}

async fn store_connection(
    tx: &mut sqlx::PgConnection,
    config: &Config,
    member: &access::Member,
    token: &UserToken,
    identity: &Identity,
    choice: Choice,
) -> Result<(), ApiFailure> {
    let team_id = config.team_id();
    let sealed = config
        .seal
        .seal(&member.workspace_id, team_id, token)
        .ok_or_else(|| api_error(StatusCode::INTERNAL_SERVER_ERROR, "slack_seal_unavailable"))?;
    store::connect(
        tx,
        member,
        NewConnection {
            team_id,
            team_name: &identity.team_name,
            plan: Plan::of(identity).as_str(),
            sealed_token: &sealed,
            granted_scopes: &identity.granted_scopes,
            choice,
        },
    )
    .await
    .map_err(access::unavailable)?;
    health::record(
        tx,
        &member.workspace_id,
        Provider::Slack,
        health::HealthChange {
            state: HealthState::Configured,
            reason: None,
        },
    )
    .await
    .map_err(access::unavailable)
}

#[utoipa::path(post, path = "/api/connectors/slack/start", operation_id = "startSlackInstall",
    request_body = ChoiceRequest,
    responses(
        (status = 200, description = "Where to approve the install, or nothing when the token file connected it", body = SlackInstallStart),
        (status = 400, description = "Invalid schedule"),
        (status = 401, description = "Sign-in required"),
        (status = 403, description = "Operator access or the request origin was refused"),
        (status = 404, description = "No Slack connector for this workspace"),
        (status = 409, description = "The token belongs to another Slack team or was refused"),
        (status = 502, description = "Slack was unavailable")))]
pub(crate) async fn start(
    State(state): State<AppState>,
    config: Option<Extension<Arc<Config>>>,
    headers: HeaderMap,
    payload: Result<Json<ChoiceRequest>, JsonRejection>,
) -> Result<Json<SlackInstallStart>, ApiFailure> {
    let (mut tx, member, config) = operator(&state, config, &headers).await?;
    let Json(payload) = payload.map_err(|_| invalid())?;
    let choice = payload.choice()?;
    match config.install() {
        Install::TokenFile(token) => {
            let token = UserToken::parse(token).ok_or_else(invalid)?;
            let identity = expected_identity(&config, &token).await?;
            store_connection(&mut tx, &config, &member, &token, &identity, choice).await?;
            tx.commit().await.map_err(access::unavailable)?;
            Ok(Json(SlackInstallStart {
                authorization_url: None,
            }))
        }
        Install::OAuth {
            client_id,
            redirect_uri,
            ..
        } => {
            let session = state.access.session_digest(&headers).ok_or_else(hidden)?;
            let nonce = access::random_token()
                .map_err(|_| api_error(StatusCode::INTERNAL_SERVER_ERROR, "entropy_unavailable"))?;
            let digest = access::digest_token(&nonce).ok_or_else(invalid)?;
            store::save_install_state(&mut tx, &session, &member, &digest, choice)
                .await
                .map_err(access::unavailable)?;
            tx.commit().await.map_err(access::unavailable)?;
            let url = client::authorize_url(
                client_id,
                redirect_uri,
                config.team_id(),
                required_scopes(choice.enterprise_install),
                &nonce,
            );
            Ok(Json(SlackInstallStart {
                authorization_url: Some(url.to_string()),
            }))
        }
    }
}

#[derive(Deserialize, ToSchema)]
#[schema(as = SlackInstallCallback)]
pub(crate) struct Callback {
    state: String,
    code: String,
}

fn valid_callback(input: &Callback) -> bool {
    access::digest_token(&input.state).is_some()
        && (1..=2048).contains(&input.code.len())
        && input
            .code
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"-_.".contains(&byte))
}

// Slack's redirect is a top-level cross-site navigation, which cannot carry the Strict session
// cookie. A same-origin form submission restores the session the install is bound to.
#[utoipa::path(get, path = "/api/connectors/slack/callback", operation_id = "returnSlackInstall",
    params(("code" = String, Query), ("state" = String, Query)),
    responses(
        (status = 200, description = "Same-origin install confirmation", body = String, content_type = "text/html"),
        (status = 400, description = "Invalid Slack install response")))]
pub(crate) async fn callback(Query(input): Query<Callback>) -> Result<Response, ApiFailure> {
    if !valid_callback(&input) {
        return Err(invalid());
    }
    let html = format!(
        r#"<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>Slack connection</title><main><h1>Slack</h1><form method="post" action="/api/connectors/slack/complete"><input type="hidden" name="state" value="{}"><input type="hidden" name="code" value="{}"><button>Finish connecting Slack</button></form></main></html>"#,
        input.state, input.code
    );
    Ok((
        [
            (header::REFERRER_POLICY, "origin"),
            (
                header::CONTENT_SECURITY_POLICY,
                "default-src 'none'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'",
            ),
        ],
        Html(html),
    )
        .into_response())
}

#[utoipa::path(post, path = "/api/connectors/slack/complete", operation_id = "completeSlackInstall",
    request_body(content = Callback, content_type = "application/x-www-form-urlencoded"),
    responses(
        (status = 303, description = "Connected; back to the Slack connection screen"),
        (status = 400, description = "Expired, used or invalid install"),
        (status = 401, description = "Sign-in required"),
        (status = 403, description = "Operator access or the request origin was refused"),
        (status = 404, description = "No Slack connector for this workspace"),
        (status = 409, description = "The install is for another Slack team; its token was revoked"),
        (status = 502, description = "Slack was unavailable")))]
pub(crate) async fn complete(
    State(state): State<AppState>,
    config: Option<Extension<Arc<Config>>>,
    headers: HeaderMap,
    Form(input): Form<Callback>,
) -> Result<Response, ApiFailure> {
    let (mut tx, member, config) = operator(&state, config, &headers).await?;
    if !valid_callback(&input) {
        return Err(invalid());
    }
    let Install::OAuth {
        client_id,
        client_secret,
        redirect_uri,
    } = config.install()
    else {
        return Err(hidden());
    };
    let session = state.access.session_digest(&headers).ok_or_else(hidden)?;
    let digest = access::digest_token(&input.state).ok_or_else(invalid)?;
    let choice = store::take_install_state(&mut tx, &session, &member, &digest)
        .await
        .map_err(access::unavailable)?
        .ok_or_else(invalid)?;
    let install = config
        .slack
        .exchange(client_id, client_secret, &input.code, redirect_uri)
        .await
        .map_err(|_| api_error(StatusCode::BAD_GATEWAY, "slack_exchange_failed"))?;
    if !install.belongs_to(config.team_id()) {
        // A token for the wrong team is withdrawn, never kept.
        let _ = config.slack.revoke(&install.token).await;
        return Err(api_error(StatusCode::CONFLICT, "slack_team_mismatch"));
    }
    let identity = match expected_identity(&config, &install.token).await {
        Ok(identity) => identity,
        Err(error) => {
            // A token for the wrong team is withdrawn, never kept.
            let _ = config.slack.revoke(&install.token).await;
            return Err(error);
        }
    };
    let identity = Identity {
        granted_scopes: if identity.granted_scopes.is_empty() {
            install.granted_scopes.clone()
        } else {
            identity.granted_scopes
        },
        ..identity
    };
    store_connection(&mut tx, &config, &member, &install.token, &identity, choice).await?;
    tx.commit().await.map_err(access::unavailable)?;
    Ok(Redirect::to(SCREEN).into_response())
}

#[utoipa::path(post, path = "/api/connectors/slack/schedule", operation_id = "scheduleSlackTests",
    request_body = ChoiceRequest,
    responses(
        (status = 200, description = "The connection with its new schedule", body = SlackConnection),
        (status = 400, description = "Invalid schedule"),
        (status = 401, description = "Sign-in required"),
        (status = 403, description = "Operator access or the request origin was refused"),
        (status = 404, description = "No Slack connection in this workspace")))]
pub(crate) async fn reschedule(
    State(state): State<AppState>,
    config: Option<Extension<Arc<Config>>>,
    headers: HeaderMap,
    payload: Result<Json<ChoiceRequest>, JsonRejection>,
) -> Result<Json<SlackConnection>, ApiFailure> {
    let (mut tx, member, config) = operator(&state, config, &headers).await?;
    let Json(payload) = payload.map_err(|_| invalid())?;
    let choice = payload.choice()?;
    if !store::update_choice(&mut tx, &member.workspace_id, choice)
        .await
        .map_err(access::unavailable)?
    {
        return Err(hidden());
    }
    let response = view(&mut tx, Some(&config), &member.workspace_id).await?;
    tx.commit().await.map_err(access::unavailable)?;
    Ok(Json(response))
}

#[utoipa::path(post, path = "/api/connectors/slack/verify", operation_id = "verifySlackConnection",
    responses(
        (status = 200, description = "The connection with the team, plan and scopes Slack reports now", body = SlackConnection),
        (status = 401, description = "Sign-in required"),
        (status = 403, description = "Operator access or the request origin was refused"),
        (status = 404, description = "No Slack connection in this workspace"),
        (status = 409, description = "Slack refused the token, or it belongs to another team"),
        (status = 502, description = "Slack was unavailable")))]
pub(crate) async fn verify(
    State(state): State<AppState>,
    config: Option<Extension<Arc<Config>>>,
    headers: HeaderMap,
) -> Result<Json<SlackConnection>, ApiFailure> {
    let (mut tx, member, config) = operator(&state, config, &headers).await?;
    let stored = store::connection(&mut tx, &member.workspace_id, true)
        .await
        .map_err(access::unavailable)?
        .ok_or_else(hidden)?;
    let token = config
        .seal
        .open(&member.workspace_id, &stored.team_id, &stored.sealed_token)
        .ok_or_else(|| api_error(StatusCode::CONFLICT, "slack_token_refused"))?;
    let identity = expected_identity(&config, &token).await?;
    store::refresh_identity(
        &mut tx,
        &member.workspace_id,
        &identity.team_name,
        Plan::of(&identity).as_str(),
        &identity.granted_scopes,
    )
    .await
    .map_err(access::unavailable)?;
    let response = view(&mut tx, Some(&config), &member.workspace_id).await?;
    tx.commit().await.map_err(access::unavailable)?;
    Ok(Json(response))
}

#[utoipa::path(post, path = "/api/connectors/slack/run", operation_id = "runSlackTests",
    responses(
        (status = 200, description = "The connection with the run just recorded", body = SlackConnection),
        (status = 401, description = "Sign-in required"),
        (status = 403, description = "Operator access or the request origin was refused"),
        (status = 404, description = "No Slack connection in this workspace"),
        (status = 500, description = "The run could not be recorded")))]
pub(crate) async fn run_now(
    State(state): State<AppState>,
    config: Option<Extension<Arc<Config>>>,
    headers: HeaderMap,
) -> Result<Json<SlackConnection>, ApiFailure> {
    let (tx, member, config) = operator(&state, config, &headers).await?;
    tx.commit().await.map_err(access::unavailable)?;
    schedule::run_tests(&state.pool, &config, Some(&member.member_id))
        .await
        .map_err(|error| match error {
            RunError::NotConnected => hidden(),
            RunError::Database => {
                api_error(StatusCode::INTERNAL_SERVER_ERROR, "slack_run_unavailable")
            }
        })?;
    let (mut tx, current, config) = operator(&state, Some(Extension(config)), &headers).await?;
    let response = view(&mut tx, Some(&config), &current.workspace_id).await?;
    tx.commit().await.map_err(access::unavailable)?;
    Ok(Json(response))
}

#[utoipa::path(post, path = "/api/connectors/slack/disconnect", operation_id = "disconnectSlack",
    responses(
        (status = 200, description = "The token was revoked in Slack and deleted here", body = SlackConnection),
        (status = 401, description = "Sign-in required"),
        (status = 403, description = "Operator access or the request origin was refused"),
        (status = 404, description = "No Slack connection in this workspace"),
        (status = 502, description = "Slack could not revoke the token; nothing was deleted")))]
pub(crate) async fn disconnect(
    State(state): State<AppState>,
    config: Option<Extension<Arc<Config>>>,
    headers: HeaderMap,
) -> Result<Json<SlackConnection>, ApiFailure> {
    let (mut tx, member, config) = operator(&state, config, &headers).await?;
    let stored = store::connection(&mut tx, &member.workspace_id, true)
        .await
        .map_err(access::unavailable)?
        .ok_or_else(hidden)?;
    // A token that no longer opens cannot be used by anyone, so there is nothing to revoke.
    if let Some(token) =
        config
            .seal
            .open(&member.workspace_id, &stored.team_id, &stored.sealed_token)
    {
        config
            .slack
            .revoke(&token)
            .await
            .map_err(|_| api_error(StatusCode::BAD_GATEWAY, "slack_revoke_failed"))?;
    }
    store::disconnect(&mut tx, &member.workspace_id)
        .await
        .map_err(access::unavailable)?;
    health::record(
        &mut tx,
        &member.workspace_id,
        Provider::Slack,
        health::HealthChange {
            state: HealthState::NotConfigured,
            reason: None,
        },
    )
    .await
    .map_err(access::unavailable)?;
    let response = view(&mut tx, Some(&config), &member.workspace_id).await?;
    tx.commit().await.map_err(access::unavailable)?;
    Ok(Json(response))
}
