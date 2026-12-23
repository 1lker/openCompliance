//! Operator routes of the Slack connection: read it, install the app, verify, run now, change the
//! schedule and disconnect.

use std::sync::Arc;

use axum::{
    Extension, Form, Json,
    extract::{Query, State, rejection::JsonRejection},
    http::HeaderMap,
    response::{IntoResponse, Redirect, Response},
};
use chrono::{DateTime, Utc};
use open_compliance_connectors::{
    oauth_return_page::ReturnPage,
    repeated_completion::{self, Claim},
};
use open_compliance_core::route_guard::{Cause, Refusal};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use super::{
    Config, Install,
    client::{self, Identity, UserToken},
    rules::{ADMIN_USERS_READ, Plan, REQUIRED_SCOPES, required_scopes},
    schedule::{self, RunError, Trigger},
    store::{self, Choice, NewConnection, Replaced, Run},
};
use crate::{
    AppError, AppState, ErrorCode, access,
    connector_contract::{
        Provider,
        health::{self, HealthState},
        schedule::INTERVAL_HOURS,
    },
    errors,
    people::PersonRef,
};

/// Where the browser lands after an install.
const SCREEN: &str = "/slack";
/// The search parameter of [`SCREEN`] that names why an install was refused.
const INSTALL_ERROR: &str = "slackError";

fn invalid_connection() -> AppError {
    errors::invalid_code(ErrorCode::InvalidSlackConnection)
}

#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = SlackConnectionDetails)]
pub struct ConnectionDetails {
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
    /// The operator confirmed that nobody signs in to this workspace through SSO. Off an
    /// Enterprise install, a member with two-factor authentication off then fails the test.
    sso_not_used: bool,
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
pub struct SlackConnection {
    /// Whether this installation has a Slack connector for this workspace.
    pub configured: bool,
    #[schema(required = true)]
    install_method: Option<InstallMethod>,
    required_scopes: Vec<String>,
    #[schema(required = true)]
    pub connection: Option<ConnectionDetails>,
    #[schema(required = true)]
    pub latest_run: Option<Run>,
    /// Connection health, recorded separately from every test outcome.
    health: HealthState,
    /// An org-level Enterprise install can succeed here: the team ID the server accepts is the
    /// Enterprise organization's. Otherwise the server administrator changes the Slack app and
    /// the team ID first.
    enterprise_install_offered: bool,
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
) -> Result<SlackConnection, AppError> {
    let config = config.filter(|config| config.workspace() == workspace);
    let stored = store::connection(connection, workspace, false)
        .await
        .map_err(errors::database_unavailable)?;
    let latest_run = store::latest_run(connection, workspace)
        .await
        .map_err(errors::database_unavailable)?;
    let health = health::current(connection, workspace, Provider::Slack)
        .await
        .map_err(errors::database_unavailable)?;
    let enterprise_install_offered =
        config.is_some_and(|config| config.accepts_organization(stored.as_ref()));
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
                sso_not_used: stored.sso_not_used,
                plan: Plan::parse(&stored.plan).unwrap_or(Plan::NotEnterprise),
                team_id: stored.read_team_id,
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
        enterprise_install_offered,
    })
}

/// The configuration of the member's workspace.
fn configured(
    config: Option<Extension<Arc<Config>>>,
    member: &access::Member,
) -> Result<Arc<Config>, AppError> {
    config
        .map(|Extension(config)| config)
        .filter(|config| config.workspace() == member.workspace_id)
        .ok_or_else(errors::not_found)
}

/// The admitted operator and the configuration, for a handler that calls Slack before it writes.
/// No transaction is open while Slack answers.
async fn operator(
    state: &AppState,
    config: Option<Extension<Arc<Config>>>,
    headers: &HeaderMap,
) -> Result<(access::Member, Arc<Config>), AppError> {
    state.access.require_private_mode()?;
    state.access.require_origin(headers)?;
    let member = access::current_member(state, headers).await?;
    let config = configured(config, &member)?;
    Ok((member, config))
}

/// The transaction that writes after the Slack calls, for the same member, still admitted.
async fn write(
    state: &AppState,
    headers: &HeaderMap,
    member: &access::Member,
) -> Result<sqlx::Transaction<'static, sqlx::Postgres>, AppError> {
    let mut tx = state
        .pool
        .begin()
        .await
        .map_err(errors::database_unavailable)?;
    access::require_same_member(&mut tx, state, headers, member).await?;
    Ok(tx)
}

/// Like [`write`], but acquires `FOR NO KEY UPDATE` on `workspaces` before locking the membership
/// row (matching `access::guard_locking_workspace`). This serializes Slack connect and disconnect
/// against closing disconnected Slack remediation tasks without proof, which hold `FOR SHARE` on
/// the same `workspaces` row (PostgreSQL Explicit Locking:
/// <https://www.postgresql.org/docs/current/explicit-locking.html#LOCKING-ROWS>).
async fn write_locking_workspace(
    state: &AppState,
    headers: &HeaderMap,
    member: &access::Member,
) -> Result<sqlx::Transaction<'static, sqlx::Postgres>, AppError> {
    let mut tx = state
        .pool
        .begin()
        .await
        .map_err(errors::database_unavailable)?;
    access::lock_workspace(&mut tx, &member.workspace_id)
        .await
        .map_err(errors::database_unavailable)?;
    access::require_same_member(&mut tx, state, headers, member).await?;
    Ok(tx)
}

/// The stored connection, read without a transaction.
async fn stored(state: &AppState, workspace: &str) -> Result<Option<store::Stored>, AppError> {
    let mut connection = state
        .pool
        .acquire()
        .await
        .map_err(errors::database_unavailable)?;
    store::connection(&mut connection, workspace, false)
        .await
        .map_err(errors::database_unavailable)
}

#[utoipa::path(get, path = "/api/connectors/slack", operation_id = "readSlackConnection",
    responses(
        (status = 200, description = "The Slack connection, its latest run and its health", body = SlackConnection),
        (status = 401, description = "Sign-in required"),
        (status = 403, description = "Operator access required"),
        (status = 404, description = "Unavailable in the public demo")))]
pub async fn read(
    State(state): State<AppState>,
    config: Option<Extension<Arc<Config>>>,
    headers: HeaderMap,
) -> Result<Json<SlackConnection>, AppError> {
    state.access.require_private_mode()?;
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let response = view(
        &mut tx,
        config.as_deref().map(Arc::as_ref),
        &member.workspace_id,
    )
    .await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(response))
}

/// The schedule and limit an operator sets when connecting or later.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = SlackScheduleRequest)]
pub struct ChoiceRequest {
    interval_hours: i32,
    /// Largest number of active owners plus admins accepted; Slack states no number.
    max_owners_and_admins: Option<i32>,
    /// When connecting: the workspace belongs to a Slack Enterprise organization, so the app is
    /// installed on the whole organization and also asks for `admin.users:read`. Accepted only
    /// where `enterpriseInstallOffered` is true. A schedule change keeps the install as it is.
    #[serde(default)]
    enterprise_install: bool,
    /// The identity provider behind Slack SSO enforces multi-factor authentication, so SSO
    /// sign-in counts for the two-factor tests on the Enterprise path.
    #[serde(default)]
    sso_enforces_mfa: bool,
    /// Nobody signs in to this workspace through SSO. Slack shows SSO sign-in only on the
    /// Enterprise path; with this confirmed, two-factor authentication being off fails the
    /// two-factor tests on every other plan. Not accepted together with `ssoEnforcesMfa`.
    #[serde(default)]
    sso_not_used: bool,
}

impl ChoiceRequest {
    fn choice(&self) -> Result<Choice, AppError> {
        // The same interval bounds as the GitHub schedule.
        if !INTERVAL_HOURS.contains(&self.interval_hours)
            || self.max_owners_and_admins.is_some_and(|limit| limit < 0)
            || (self.sso_not_used && self.sso_enforces_mfa)
        {
            return Err(errors::invalid_code(ErrorCode::InvalidSlackSchedule));
        }
        Ok(Choice {
            interval_hours: self.interval_hours,
            max_owners_and_admins: self.max_owners_and_admins,
            enterprise_install: self.enterprise_install,
            sso_enforces_mfa: self.sso_enforces_mfa,
            sso_not_used: self.sso_not_used,
        })
    }
}

#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct SlackInstallStart {
    /// Where to approve the install in Slack; null when the token came from the token file and
    /// the connection is already stored.
    #[schema(required = true)]
    pub authorization_url: Option<String>,
}

fn refused(error: client::SlackError) -> AppError {
    match error {
        client::SlackError::Authentication | client::SlackError::MissingScope => {
            errors::conflict(ErrorCode::SlackTokenRefused)
        }
        _ => AppError::bad_gateway(ErrorCode::SlackUnavailable),
    }
}

/// The team the token belongs to, when it is the expected one.
async fn expected_identity(config: &Config, token: &UserToken) -> Result<Identity, AppError> {
    let identity = config.slack.identify(token).await.map_err(refused)?;
    let expected = config.team_id();
    if identity.team_id != expected && identity.enterprise_id.as_deref() != Some(expected) {
        return Err(errors::conflict(ErrorCode::SlackTeamMismatch));
    }
    Ok(identity)
}

/// Stores the connection in `tx` and returns the one it replaced.
async fn store_connection(
    tx: &mut sqlx::PgConnection,
    config: &Config,
    member: &access::Member,
    token: &UserToken,
    identity: &Identity,
    choice: Choice,
) -> Result<Option<Replaced>, AppError> {
    let team_id = config.team_id();
    let sealed = config
        .seal
        .seal(&member.workspace_id, team_id, token)
        .ok_or_else(|| AppError::internal(ErrorCode::SlackSealUnavailable))?;
    let replaced = store::connect(
        tx,
        member,
        NewConnection {
            team_id,
            identity,
            plan: Plan::of(identity).as_str(),
            sealed_token: &sealed,
            choice,
        },
    )
    .await
    .map_err(errors::database_unavailable)?;
    health::record(
        tx,
        &member.workspace_id,
        Provider::Slack,
        health::HealthChange {
            state: HealthState::Verified,
            reason: None,
        },
    )
    .await
    .map_err(errors::database_unavailable)?;
    Ok(replaced)
}

/// After a reconnect commits: the token it replaced is withdrawn in Slack when it is not the new
/// one, so no earlier admin's token stays valid. Best effort, as for a wrong team's token.
async fn revoke_replaced(
    config: &Config,
    workspace: &str,
    replaced: Option<Replaced>,
    current: &UserToken,
) {
    let earlier = replaced.and_then(|replaced| {
        config
            .seal
            .open(workspace, &replaced.team_id, &replaced.sealed_token)
    });
    if let Some(earlier) = earlier
        && earlier != *current
    {
        let _ = config.slack.revoke(&earlier).await;
    }
}

/// Connects with `token`, which Slack issued for `identity`, and withdraws the token it replaced.
async fn connect(
    state: &AppState,
    headers: &HeaderMap,
    config: &Config,
    member: &access::Member,
    token: &UserToken,
    identity: &Identity,
    choice: Choice,
) -> Result<(), AppError> {
    let mut tx = write_locking_workspace(state, headers, member).await?;
    let replaced = store_connection(&mut tx, config, member, token, identity, choice).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    revoke_replaced(config, &member.workspace_id, replaced, token).await;
    Ok(())
}

#[utoipa::path(post, path = "/api/connectors/slack/start", operation_id = "startSlackInstall",
    request_body = ChoiceRequest,
    responses(
        (status = 200, description = "Where to approve the install, or nothing when the token file connected it", body = SlackInstallStart),
        (status = 400, description = "Invalid schedule"),
        (status = 401, description = "Sign-in required"),
        (status = 403, description = "Operator access or the request origin was refused"),
        (status = 404, description = "No Slack connector for this workspace"),
        (status = 409, description = "The token belongs to another Slack team or was refused, or the Enterprise install was asked for where the server accepts a workspace"),
        (status = 502, description = "Slack was unavailable")))]
pub async fn start(
    State(state): State<AppState>,
    config: Option<Extension<Arc<Config>>>,
    headers: HeaderMap,
    payload: Result<Json<ChoiceRequest>, JsonRejection>,
) -> Result<Json<SlackInstallStart>, AppError> {
    let (member, config) = operator(&state, config, &headers).await?;
    let Json(payload) = payload.map_err(|_| invalid_connection())?;
    let choice = payload.choice()?;
    if choice.enterprise_install
        && !config.accepts_organization(stored(&state, &member.workspace_id).await?.as_ref())
    {
        return Err(errors::conflict(
            ErrorCode::SlackEnterpriseInstallUnavailable,
        ));
    }
    match config.install() {
        Install::TokenFile(token) => {
            let identity = expected_identity(&config, token).await?;
            connect(&state, &headers, &config, &member, token, &identity, choice).await?;
            Ok(Json(SlackInstallStart {
                authorization_url: None,
            }))
        }
        Install::OAuth {
            client_id,
            redirect_uri,
            ..
        } => {
            let session = state
                .access
                .session_digest(&headers)
                .ok_or_else(errors::not_found)?;
            let nonce = access::random_token()
                .map_err(|_| AppError::internal(ErrorCode::EntropyUnavailable))?;
            let digest = access::digest_token(&nonce).ok_or_else(invalid_connection)?;
            let mut tx = write(&state, &headers, &member).await?;
            store::save_install_state(&mut tx, &session, &member, &digest, choice)
                .await
                .map_err(errors::database_unavailable)?;
            tx.commit().await.map_err(errors::database_unavailable)?;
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

/// What Slack sends back to the callback: the code and state of an approved install, or the
/// error of one the person cancelled.
#[derive(Deserialize)]
pub struct Return {
    #[serde(default)]
    state: Option<String>,
    #[serde(default)]
    code: Option<String>,
    #[serde(default)]
    error: Option<String>,
}

#[derive(Deserialize, ToSchema)]
#[schema(as = SlackInstallCallback)]
pub struct Callback {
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

/// Back to the Slack screen, naming why the install did not finish.
fn install_refused(code: &str) -> Response {
    Redirect::to(&format!("{SCREEN}?{INSTALL_ERROR}={code}")).into_response()
}

/// The guard's refusal of the install's completion, which the browser submits as a page: back to
/// the Slack screen with what stopped it, as the handler's own refusals do.
pub(crate) fn install_not_allowed(refusal: Refusal) -> Response {
    install_refused(match refusal.cause() {
        Cause::SessionEnded => "slack_session_ended",
        Cause::RoleNotAllowed => "slack_role_not_allowed",
        Cause::OriginNotAllowed => "slack_origin_refused",
        Cause::Unavailable => "slack_not_connected",
    })
}

// Slack's redirect is a top-level cross-site navigation, which cannot carry the Strict session
// cookie. A same-origin form submission restores the session the install is bound to.
#[utoipa::path(get, path = "/api/connectors/slack/callback", operation_id = "returnSlackInstall",
    params(("code" = Option<String>, Query), ("state" = Option<String>, Query), ("error" = Option<String>, Query)),
    responses(
        (status = 200, description = "Same-origin install confirmation", body = String, content_type = "text/html"),
        (status = 303, description = "The install was cancelled or its answer is invalid; back to the Slack connection screen, which names the reason"),
        (status = 404, description = "No Slack connector on this server")))]
pub async fn callback(
    config: Option<Extension<Arc<Config>>>,
    Query(input): Query<Return>,
) -> Response {
    if config.is_none() {
        return errors::not_found().into_response();
    }
    let (Some(state), Some(code), None) = (input.state, input.code, input.error.as_deref()) else {
        return install_refused(if input.error.is_some() {
            "slack_install_cancelled"
        } else {
            "invalid_slack_connection"
        });
    };
    let input = Callback { state, code };
    if !valid_callback(&input) {
        return install_refused("invalid_slack_connection");
    }
    ReturnPage {
        title: "Slack connection",
        heading: "Finish connecting Slack",
        next: "Slack approved the installation. Choose the button to return to Slack in Open Compliance and save the connection.",
        button: "Finish connecting Slack",
        action: "/api/connectors/slack/complete",
        screen: SCREEN,
    }
    .response(&input.state, &input.code)
}

#[utoipa::path(post, path = "/api/connectors/slack/complete", operation_id = "completeSlackInstall",
    request_body(content = Callback, content_type = "application/x-www-form-urlencoded"),
    responses(
        (status = 303, description = "Back to the Slack connection screen. A refused install names its reason in the slackError search parameter: an expired, used or invalid install, another Slack team (its token is revoked), Slack unavailable, a session that ended, a role that may not connect, or a request that did not come from the application's own page")))]
pub async fn complete(
    State(state): State<AppState>,
    config: Option<Extension<Arc<Config>>>,
    headers: HeaderMap,
    Form(input): Form<Callback>,
) -> Response {
    let key = state
        .access
        .session_digest(&headers)
        .zip(access::digest_token(&input.state))
        .map(|(session, state)| (session.to_vec(), state.to_vec()));
    // A second press while the first is at Slack waits for it, and lands where it lands.
    let outcome = match repeated_completion::claim(key).await {
        Claim::First(outcome) => outcome,
        Claim::Repeat(true) => return Redirect::to(SCREEN).into_response(),
        Claim::Repeat(false) => return install_refused(invalid_connection().code().as_str()),
    };
    let run = async move {
        let result = install(&state, config, &headers, &input).await;
        outcome.tell(result.is_ok());
        result
    };
    // Dropping the request for its repeat must not leave a token Slack issued neither stored nor
    // revoked.
    match repeated_completion::outlive_request(run).await {
        Some(Ok(())) => Redirect::to(SCREEN).into_response(),
        Some(Err(error)) => install_refused(error.code().as_str()),
        None => install_refused(invalid_connection().code().as_str()),
    }
}

/// Uses up the install state of this session and member in its own committed transaction,
/// before any Slack call, so a refused install cannot be tried again with it.
async fn consume(
    state: &AppState,
    headers: &HeaderMap,
    member: &access::Member,
    input: &Callback,
) -> Result<Choice, AppError> {
    let session = state
        .access
        .session_digest(headers)
        .ok_or_else(errors::not_found)?;
    let digest = access::digest_token(&input.state).ok_or_else(invalid_connection)?;
    let mut tx = write(state, headers, member).await?;
    let choice = store::take_install_state(&mut tx, &session, member, &digest)
        .await
        .map_err(errors::database_unavailable)?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    choice.ok_or_else(invalid_connection)
}

async fn install(
    state: &AppState,
    config: Option<Extension<Arc<Config>>>,
    headers: &HeaderMap,
    input: &Callback,
) -> Result<(), AppError> {
    let (member, config) = operator(state, config, headers).await?;
    if !valid_callback(input) {
        return Err(invalid_connection());
    }
    let Install::OAuth {
        client_id,
        client_secret,
        redirect_uri,
    } = config.install()
    else {
        return Err(errors::not_found());
    };
    let choice = consume(state, headers, &member, input).await?;
    let install = config
        .slack
        .exchange(client_id, client_secret.expose(), &input.code, redirect_uri)
        .await
        .map_err(|_| AppError::bad_gateway(ErrorCode::SlackExchangeFailed))?;
    let connected = async {
        if !install.belongs_to(config.team_id()) {
            return Err(errors::conflict(ErrorCode::SlackTeamMismatch));
        }
        let identity = expected_identity(&config, &install.token).await?;
        let identity = Identity {
            granted_scopes: if identity.granted_scopes.is_empty() {
                install.granted_scopes.clone()
            } else {
                identity.granted_scopes
            },
            ..identity
        };
        connect(
            state,
            headers,
            &config,
            &member,
            &install.token,
            &identity,
            choice,
        )
        .await
    }
    .await;
    if connected.is_err() {
        // A token that is not stored, for the wrong team or after a refusal, is withdrawn.
        let _ = config.slack.revoke(&install.token).await;
    }
    connected
}

#[utoipa::path(post, path = "/api/connectors/slack/schedule", operation_id = "scheduleSlackTests",
    request_body = ChoiceRequest,
    responses(
        (status = 200, description = "The connection with its new schedule", body = SlackConnection),
        (status = 400, description = "Invalid schedule"),
        (status = 401, description = "Sign-in required"),
        (status = 403, description = "Operator access or the request origin was refused"),
        (status = 404, description = "No Slack connection in this workspace")))]
pub async fn reschedule(
    State(state): State<AppState>,
    config: Option<Extension<Arc<Config>>>,
    headers: HeaderMap,
    payload: Result<Json<ChoiceRequest>, JsonRejection>,
) -> Result<Json<SlackConnection>, AppError> {
    state.access.require_private_mode()?;
    state.access.require_origin(&headers)?;
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let config = configured(config, &member)?;
    let Json(payload) = payload.map_err(|_| invalid_connection())?;
    let choice = payload.choice()?;
    if !store::update_choice(&mut tx, &member.workspace_id, choice)
        .await
        .map_err(errors::database_input)?
    {
        return Err(errors::not_found());
    }
    let response = view(&mut tx, Some(&config), &member.workspace_id).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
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
pub async fn verify(
    State(state): State<AppState>,
    config: Option<Extension<Arc<Config>>>,
    headers: HeaderMap,
) -> Result<Json<SlackConnection>, AppError> {
    let (member, config) = operator(&state, config, &headers).await?;
    let stored = stored(&state, &member.workspace_id)
        .await?
        .ok_or_else(errors::not_found)?;
    let token = config
        .seal
        .open(&member.workspace_id, &stored.team_id, &stored.sealed_token)
        .ok_or_else(|| errors::conflict(ErrorCode::SlackTokenRefused))?;
    let identity = expected_identity(&config, &token).await?;
    let mut tx = write(&state, &headers, &member).await?;
    // A reconnect or disconnect meanwhile leaves the newer connection as it is.
    if store::still_connected(&mut tx, &member.workspace_id, stored.claim_fence)
        .await
        .map_err(errors::database_unavailable)?
    {
        store::refresh_identity(&mut tx, &member.workspace_id, &identity)
            .await
            .map_err(errors::database_unavailable)?;
    }
    let response = view(&mut tx, Some(&config), &member.workspace_id).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(response))
}

#[utoipa::path(post, path = "/api/connectors/slack/run", operation_id = "runSlackTests",
    responses(
        (status = 200, description = "The connection with the run just recorded", body = SlackConnection),
        (status = 401, description = "Sign-in required"),
        (status = 403, description = "Operator access or the request origin was refused"),
        (status = 404, description = "No Slack connection in this workspace, or it changed during the run"),
        (status = 409, description = "A run is already in progress (run_in_progress)", body = open_compliance_core::ApiError),
        (status = 500, description = "The run could not be recorded")))]
pub async fn run_now(
    State(state): State<AppState>,
    config: Option<Extension<Arc<Config>>>,
    headers: HeaderMap,
) -> Result<Json<SlackConnection>, AppError> {
    let (member, config) = operator(&state, config, &headers).await?;
    let mut tx = write(&state, &headers, &member).await?;
    let stored = store::connection(&mut tx, &member.workspace_id, true)
        .await
        .map_err(errors::database_unavailable)?
        .ok_or_else(errors::not_found)?;
    let lease = store::claim_run(&mut tx, &member.workspace_id, false)
        .await
        .map_err(errors::database_unavailable)?
        .ok_or_else(|| errors::conflict(ErrorCode::RunInProgress))?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    let result = schedule::run_tests(
        &state.pool,
        &config,
        Trigger::Manual {
            state: &state,
            headers: &headers,
            member: &member,
        },
        stored,
    )
    .await;
    let mut connection = state
        .pool
        .acquire()
        .await
        .map_err(errors::database_unavailable)?;
    store::release(&mut connection, &member.workspace_id, lease)
        .await
        .map_err(errors::database_unavailable)?;
    drop(connection);
    result.map_err(|error| match error {
        RunError::NotConnected => errors::not_found(),
        RunError::Refused(status, code) => AppError::new(status, code),
        RunError::Database => AppError::internal(ErrorCode::SlackRunUnavailable),
        RunError::ServerBusy => errors::server_busy_error(),
    })?;
    let mut tx = write(&state, &headers, &member).await?;
    let response = view(&mut tx, Some(&config), &member.workspace_id).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(response))
}

#[utoipa::path(post, path = "/api/connectors/slack/disconnect", operation_id = "disconnectSlack",
    responses(
        (status = 200, description = "The token was revoked in Slack and deleted here", body = SlackConnection),
        (status = 401, description = "Sign-in required"),
        (status = 403, description = "Operator access or the request origin was refused"),
        (status = 404, description = "No Slack connection in this workspace"),
        (status = 409, description = "The connection was replaced while its token was revoked; nothing was deleted"),
        (status = 502, description = "Slack could not revoke the token; nothing was deleted")))]
pub async fn disconnect(
    State(state): State<AppState>,
    config: Option<Extension<Arc<Config>>>,
    headers: HeaderMap,
) -> Result<Json<SlackConnection>, AppError> {
    let (member, config) = operator(&state, config, &headers).await?;
    let stored = stored(&state, &member.workspace_id)
        .await?
        .ok_or_else(errors::not_found)?;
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
            .map_err(|_| AppError::bad_gateway(ErrorCode::SlackRevokeFailed))?;
    }
    let mut tx = write_locking_workspace(&state, &headers, &member).await?;
    if !store::still_connected(&mut tx, &member.workspace_id, stored.claim_fence)
        .await
        .map_err(errors::database_unavailable)?
    {
        return Err(errors::conflict(ErrorCode::SlackConnectionChanged));
    }
    store::disconnect(&mut tx, &member.workspace_id)
        .await
        .map_err(errors::database_unavailable)?;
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
    .map_err(errors::database_unavailable)?;
    let response = view(&mut tx, Some(&config), &member.workspace_id).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(response))
}
