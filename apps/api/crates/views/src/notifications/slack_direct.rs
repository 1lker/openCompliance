//! A member's own notices as direct Slack messages.
//!
//! An administrator creates a Slack app for it and saves its bot token here. The app is separate
//! from the read-only Slack connector and asks for [`PERMISSIONS`] only. The token is sealed with
//! the server encryption secret and never sent back.
//!
//! The person is found by their contact address at every send, so nobody is remembered by a Slack
//! ID that may have moved on. No match, or one that is not certain, sends nothing and the delivery
//! log says so.

use std::{sync::Arc, time::Duration};

use axum::{
    Extension, Json,
    extract::{State, rejection::JsonRejection},
    http::{HeaderMap, StatusCode},
};
use chrono::{DateTime, Utc};
use open_compliance_core::{
    connector_response_limit::read_response_body,
    http_defaults::{REQUEST_TIMEOUT, USER_AGENT},
};
use reqwest::{Client, header, redirect::Policy};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::{Value, json};
use sqlx::{FromRow, PgConnection, PgPool};
use url::Url;
use utoipa::ToSchema;

use super::{
    config::Config,
    destinations::{DestinationTestHooks, NotificationSeal},
    message::Message,
    routes::{NotificationDeliveryDetail, require_non_demo, runtime_config},
    store::{self, NewDelivery, SLACK_DIRECT},
    transport::{AttemptOutcome, Failure},
    worker,
};
use crate::{
    ApiError, AppError, AppState, ErrorCode,
    access::{self, Member},
    errors,
    secret_wipe::WipedString,
};

const EVENT_CONNECTED: &str = "slack_messages_connected";
const EVENT_REMOVED: &str = "slack_messages_removed";

/// Where the Slack Web API answers.
const API_ORIGIN: &str = "https://slack.com/api/";
/// Where an administrator creates a Slack app; `manifest_json` fills the form in:
/// <https://docs.slack.dev/app-manifests/configuring-apps-with-app-manifests>
const CREATE_APP_URL: &str = "https://api.slack.com/apps";
/// The bot permissions the app asks for: find a person by address (`users:read.email`, which Slack
/// grants only together with `users:read`), open the conversation with them and write in it.
pub(super) const PERMISSIONS: [&str; 4] =
    ["chat:write", "im:write", "users:read", "users:read.email"];
/// The app's name in Slack. Slack allows 35 characters.
const APP_NAME: &str = "Open Compliance";
/// Slack allows 140 characters.
const APP_DESCRIPTION: &str = "Sends each person their own Open Compliance notices.";
/// How a bot token begins.
const BOT_TOKEN_PREFIX: &str = "xoxb-";
/// The longest token accepted, as for the Slack connector.
const MAX_TOKEN_LENGTH: usize = 8192;
/// The response header in which Slack lists the scopes a token holds.
const GRANTED_SCOPES_HEADER: &str = "x-oauth-scopes";
/// Larger answers than one person or one message are not Slack's.
const MAX_ANSWER_BYTES: usize = 256 * 1024;
/// Longest wait Slack may ask for within one attempt; a longer one ends the attempt, and the
/// message is tried again later. Three calls with this wait stay within the lease of one attempt.
const MAX_RATE_LIMIT_WAIT: Duration = Duration::from_secs(30);
/// The wait when Slack names none.
const DEFAULT_RATE_LIMIT_WAIT: Duration = Duration::from_secs(1);

/// Why a Slack call gave no usable answer.
#[derive(Clone, Debug, PartialEq, Eq)]
enum CallError {
    Timeout,
    Unreachable,
    RateLimited(Duration),
    /// An answer that is not the Web API's, with its HTTP status.
    Unexpected(Option<i16>),
    /// Slack's own error code.
    Refused(String),
}

impl CallError {
    /// The token itself is refused or may not do this: only an administrator can repair it.
    fn is_access(&self) -> bool {
        matches!(self, Self::Refused(code) if matches!(
            code.as_str(),
            "not_authed" | "invalid_auth" | "token_revoked" | "token_expired" | "account_inactive"
                | "missing_scope" | "no_permission" | "not_allowed_token_type" | "access_denied"
                | "org_login_required" | "team_access_not_granted"
        ))
    }

    fn outcome(self) -> AttemptOutcome {
        match self {
            Self::Timeout => AttemptOutcome::err(Failure::Timeout, None),
            Self::Unreachable => AttemptOutcome::err(Failure::Unreachable, None),
            Self::RateLimited(_) => AttemptOutcome::err(
                Failure::Rejected,
                i16::try_from(StatusCode::TOO_MANY_REQUESTS.as_u16()).ok(),
            ),
            Self::Unexpected(status) => AttemptOutcome::err(Failure::Rejected, status),
            refused if refused.is_access() => {
                AttemptOutcome::err(Failure::SlackAccessRefused, None)
            }
            Self::Refused(_) => AttemptOutcome::err(Failure::Rejected, None),
        }
    }
}

struct Slack<'a> {
    http: Client,
    origin: Url,
    token: &'a str,
}

#[cfg(any(test, feature = "test-support"))]
fn api_origin(hooks: Option<&DestinationTestHooks>) -> Option<Url> {
    hooks
        .and_then(|hooks| hooks.forward_to.clone())
        .or_else(|| Url::parse(API_ORIGIN).ok())
}

#[cfg(not(any(test, feature = "test-support")))]
fn api_origin(_hooks: Option<&DestinationTestHooks>) -> Option<Url> {
    Url::parse(API_ORIGIN).ok()
}

#[derive(Deserialize)]
struct Envelope {
    ok: bool,
    #[serde(default)]
    error: Option<String>,
}

impl<'a> Slack<'a> {
    fn new(token: &'a str, hooks: Option<&DestinationTestHooks>) -> Option<Self> {
        let origin = api_origin(hooks)?;
        let http = Client::builder()
            .https_only(origin.scheme() == "https")
            .redirect(Policy::none())
            .timeout(REQUEST_TIMEOUT)
            .user_agent(USER_AGENT)
            .build()
            .ok()?;
        Some(Self {
            http,
            origin,
            token,
        })
    }

    /// One call, waiting once when Slack asks for a short wait.
    async fn call<T: DeserializeOwned>(
        &self,
        method: &str,
        body: &Body<'_>,
    ) -> Result<(T, Vec<String>), CallError> {
        match self.call_once(method, body).await {
            Err(CallError::RateLimited(wait)) if wait <= MAX_RATE_LIMIT_WAIT => {
                tokio::time::sleep(wait).await;
                self.call_once(method, body).await
            }
            answer => answer,
        }
    }

    async fn call_once<T: DeserializeOwned>(
        &self,
        method: &str,
        body: &Body<'_>,
    ) -> Result<(T, Vec<String>), CallError> {
        let url = self
            .origin
            .join(method)
            .map_err(|_| CallError::Unreachable)?;
        let request = self.http.post(url).bearer_auth(self.token);
        let request = match body {
            Body::Form(fields) => request.form(fields),
            Body::Json(value) => request.json(value),
        };
        let response = request.send().await.map_err(|error| {
            if error.is_timeout() {
                CallError::Timeout
            } else {
                CallError::Unreachable
            }
        })?;
        let status = response.status();
        if status == StatusCode::TOO_MANY_REQUESTS {
            let wait = response
                .headers()
                .get(header::RETRY_AFTER)
                .and_then(|value| value.to_str().ok()?.trim().parse().ok())
                .map_or(DEFAULT_RATE_LIMIT_WAIT, Duration::from_secs);
            return Err(CallError::RateLimited(wait));
        }
        let unexpected = || CallError::Unexpected(i16::try_from(status.as_u16()).ok());
        if !status.is_success() {
            return Err(unexpected());
        }
        let scopes = response
            .headers()
            .get(GRANTED_SCOPES_HEADER)
            .and_then(|value| value.to_str().ok())
            .unwrap_or_default()
            .split(',')
            .map(str::trim)
            .filter(|scope| !scope.is_empty())
            .map(str::to_owned)
            .collect();
        let answer = read_response_body(response, None, Some(MAX_ANSWER_BYTES))
            .await
            .map_err(|_| unexpected())?;
        let envelope: Envelope = serde_json::from_slice(&answer).map_err(|_| unexpected())?;
        if !envelope.ok {
            return Err(match envelope.error.as_deref() {
                Some("ratelimited") => CallError::RateLimited(DEFAULT_RATE_LIMIT_WAIT),
                Some(code) => CallError::Refused(code.to_owned()),
                None => unexpected(),
            });
        }
        let value = serde_json::from_slice(&answer).map_err(|_| unexpected())?;
        Ok((value, scopes))
    }
}

/// `users.lookupByEmail` and `auth.test` read form fields only; the others take JSON.
enum Body<'a> {
    Form(&'a [(&'a str, &'a str)]),
    Json(Value),
}

/// Who a token belongs to, as `auth.test` reports it.
#[derive(Deserialize)]
struct Identity {
    team_id: String,
    #[serde(default)]
    team: String,
    /// Present for a bot token only.
    #[serde(default)]
    bot_id: Option<String>,
}

#[derive(Deserialize)]
struct Found {
    user: Person,
}

/// A Slack user as `users.lookupByEmail` returns it:
/// <https://docs.slack.dev/reference/objects/user-object>
#[derive(Deserialize)]
struct Person {
    id: String,
    #[serde(default)]
    team_id: Option<String>,
    #[serde(default)]
    deleted: bool,
    #[serde(default)]
    is_bot: bool,
    #[serde(default)]
    is_workflow_bot: bool,
    /// Of another organization, known through a shared channel only.
    #[serde(default)]
    is_stranger: bool,
    #[serde(default)]
    profile: Profile,
    /// On an Enterprise organization, the workspaces the person belongs to.
    #[serde(default)]
    enterprise_user: Option<EnterpriseUser>,
}

#[derive(Default, Deserialize)]
struct Profile {
    #[serde(default)]
    email: Option<String>,
}

#[derive(Deserialize)]
struct EnterpriseUser {
    #[serde(default)]
    teams: Vec<String>,
}

impl Person {
    /// Whether this is certainly the person of `address` in the connected Slack workspace.
    fn is_certain(&self, address: &str, team: &str) -> bool {
        let same_address = self
            .profile
            .email
            .as_deref()
            .is_some_and(|email| email.trim().to_lowercase() == address.trim().to_lowercase());
        let same_team = self.team_id.as_deref() == Some(team)
            || self
                .enterprise_user
                .as_ref()
                .is_some_and(|user| user.teams.iter().any(|listed| listed == team));
        same_address
            && same_team
            && !self.deleted
            && !self.is_bot
            && !self.is_workflow_bot
            && !self.is_stranger
    }
}

#[derive(Deserialize)]
struct Opened {
    channel: Conversation,
}

#[derive(Deserialize)]
struct Conversation {
    id: String,
}

#[derive(FromRow)]
struct Row {
    team_id: String,
    team_name: String,
    granted_scopes: Vec<String>,
    sealed_token: Vec<u8>,
    connected_at: DateTime<Utc>,
}

async fn load(connection: &mut PgConnection, workspace: &str) -> Result<Option<Row>, sqlx::Error> {
    sqlx::query_as(
        "SELECT team_id, team_name, granted_scopes, sealed_token, connected_at
         FROM workspace_slack_messages WHERE workspace_id = $1",
    )
    .bind(workspace)
    .fetch_optional(connection)
    .await
}

/// Whether the workspace sends members direct Slack messages.
pub(super) async fn connected(
    connection: &mut PgConnection,
    workspace: &str,
) -> Result<bool, sqlx::Error> {
    Ok(connected_at(connection, workspace).await?.is_some())
}

/// Since when the workspace sends members direct Slack messages. A new token
/// for the same Slack workspace keeps the time.
pub(super) async fn connected_at(
    connection: &mut PgConnection,
    workspace: &str,
) -> Result<Option<DateTime<Utc>>, sqlx::Error> {
    sqlx::query_scalar("SELECT connected_at FROM workspace_slack_messages WHERE workspace_id = $1")
        .bind(workspace)
        .fetch_optional(connection)
        .await
}

/// Whether another active member has the same contact address: one Slack account then stands for
/// two people here, and it is unclear whose notice it would get.
async fn address_is_shared(
    connection: &mut PgConnection,
    workspace: &str,
    member: &str,
    address: &str,
) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT EXISTS (
             SELECT FROM workspace_members m
             JOIN workspace_member_profiles p USING (workspace_id, member_id)
             WHERE m.workspace_id = $1 AND m.member_id <> $2 AND p.deactivated_at IS NULL
               AND lower(btrim(p.contact_email)) = lower(btrim($3)))",
    )
    .bind(workspace)
    .bind(member)
    .bind(address)
    .fetch_one(connection)
    .await
}

/// Why the newest direct message to a member found nobody in Slack. A message that was never tried,
/// such as one from before the setup, says nothing about that.
pub(super) async fn match_problem(
    connection: &mut PgConnection,
    workspace: &str,
    member: &str,
) -> Result<Option<String>, sqlx::Error> {
    let newest: Option<Option<String>> = sqlx::query_scalar(
        "SELECT failure FROM notification_deliveries
         WHERE workspace_id = $1 AND recipient_member_id = $2 AND channel = 'slack_direct'
           AND attempts > 0
         ORDER BY id DESC LIMIT 1",
    )
    .bind(workspace)
    .bind(member)
    .fetch_optional(connection)
    .await?;
    Ok(newest.flatten().filter(|failure| {
        [Failure::SlackPersonNotFound, Failure::SlackPersonUnclear]
            .iter()
            .any(|problem| problem.as_str() == failure)
    }))
}

/// Sends one message to one member. Slack is asked with no database connection held.
#[allow(clippy::too_many_arguments)]
pub(super) async fn send(
    pool: &PgPool,
    seal: Option<&NotificationSeal>,
    workspace: &str,
    member: &str,
    address: &str,
    message: &Message,
    origin: &str,
    language: &str,
    hooks: Option<&DestinationTestHooks>,
) -> AttemptOutcome {
    let read = async {
        let mut connection = pool.acquire().await?;
        let row = load(&mut connection, workspace).await?;
        let shared = address_is_shared(&mut connection, workspace, member, address).await?;
        Ok::<_, sqlx::Error>((row, shared))
    }
    .await;
    let (row, shared) = match read {
        Ok((Some(row), shared)) => (row, shared),
        Ok((None, _)) => return AttemptOutcome::err(Failure::NotConfigured, None),
        Err(_) => return AttemptOutcome::err(Failure::Unreachable, None),
    };
    let Some(token) = seal.and_then(|seal| seal.open_slack_token(workspace, &row.sealed_token))
    else {
        return AttemptOutcome::err(Failure::NotConfigured, None);
    };
    if shared {
        return AttemptOutcome::err(Failure::SlackPersonUnclear, None);
    }
    let Some(slack) = Slack::new(token.as_str(), hooks) else {
        return AttemptOutcome::err(Failure::NotConfigured, None);
    };
    let found: Result<(Found, _), _> = slack
        .call("users.lookupByEmail", &Body::Form(&[("email", address)]))
        .await;
    let person = match found {
        Ok((found, _)) => found.user,
        Err(CallError::Refused(code)) if code == "users_not_found" => {
            return AttemptOutcome::err(Failure::SlackPersonNotFound, None);
        }
        Err(error) => return error.outcome(),
    };
    if !person.is_certain(address, &row.team_id) {
        return AttemptOutcome::err(Failure::SlackPersonUnclear, None);
    }
    let opened: Result<(Opened, _), _> = slack
        .call(
            "conversations.open",
            &Body::Json(json!({ "users": person.id })),
        )
        .await;
    let channel = match opened {
        Ok((opened, _)) => opened.channel.id,
        // Slack found the address but lets nobody write to that person.
        Err(CallError::Refused(code))
            if matches!(
                code.as_str(),
                "user_not_found" | "user_disabled" | "user_not_visible" | "cannot_dm_bot"
            ) =>
        {
            return AttemptOutcome::err(Failure::SlackPersonUnclear, None);
        }
        Err(error) => return error.outcome(),
    };
    let mut body = message.slack_direct(origin, language);
    body["channel"] = json!(channel);
    match slack
        .call::<Envelope>("chat.postMessage", &Body::Json(body))
        .await
    {
        Ok(_) => AttemptOutcome::ok(None),
        Err(error) => error.outcome(),
    }
}

/// The Slack workspace whose members get direct messages. The token is never returned.
#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct SlackMessagesConnection {
    team_name: String,
    connected_at: DateTime<Utc>,
    /// Permissions the token holds beyond the ones the messages need.
    extra_permissions: Vec<String>,
    /// False when the token no longer opens (the encryption secret changed): it has to be entered
    /// again.
    token_opens: bool,
    /// `sent`, `failed` or `pending` (retrying) for the newest message Slack was asked to deliver.
    #[schema(required = true)]
    last_status: Option<String>,
    /// Why the newest attempt did not deliver.
    #[schema(required = true)]
    last_failure: Option<String>,
    #[schema(required = true)]
    last_attempt_at: Option<DateTime<Utc>>,
}

/// Direct Slack messages to members, as Settings shows them.
#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct SlackMessages {
    access: Member,
    #[schema(required = true)]
    connection: Option<SlackMessagesConnection>,
    /// Opens Slack's form for a new app, filled in with the permissions the messages need.
    create_app_url: String,
    /// The server can seal a token (it has an encryption secret).
    can_save_secrets: bool,
    /// False on an example or read-only server.
    can_change: bool,
}

/// The bot token of the Slack app an administrator created for the messages.
#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SlackMessagesInput {
    #[schema(write_only)]
    token: String,
}

fn create_app_url() -> String {
    let manifest = json!({
        "display_information": { "name": APP_NAME, "description": APP_DESCRIPTION },
        "features": {
            "app_home": { "messages_tab_enabled": true, "messages_tab_read_only_enabled": true },
            "bot_user": { "display_name": APP_NAME },
        },
        "oauth_config": { "scopes": { "bot": PERMISSIONS } },
    });
    Url::parse_with_params(
        CREATE_APP_URL,
        [
            ("new_app", "1"),
            ("manifest_json", manifest.to_string().as_str()),
        ],
    )
    // Form encoding writes a space as "+", which Slack would show in the app's name.
    .map_or_else(
        |_| CREATE_APP_URL.to_owned(),
        |url| String::from(url).replace('+', "%20"),
    )
}

fn can_change(state: &AppState) -> bool {
    !(state.access.approval_example || state.access.read_only || state.access.public_demo)
}

fn require_changeable(state: &AppState) -> Result<(), AppError> {
    if can_change(state) {
        Ok(())
    } else {
        Err(errors::conflict(ErrorCode::ConnectorUnavailable))
    }
}

async fn view(
    connection: &mut PgConnection,
    state: &AppState,
    seal: Option<&NotificationSeal>,
    member: Member,
) -> Result<SlackMessages, AppError> {
    let row = load(connection, &member.workspace_id)
        .await
        .map_err(errors::database_unavailable)?;
    let last = store::last_attempts(connection, &member.workspace_id, &[SLACK_DIRECT])
        .await
        .map_err(errors::database_unavailable)?
        .pop()
        // An attempt with an earlier token says nothing about this one.
        .filter(|last| row.as_ref().is_some_and(|row| last.at >= row.connected_at));
    Ok(SlackMessages {
        connection: row.map(|row| SlackMessagesConnection {
            token_opens: seal
                .and_then(|seal| seal.open_slack_token(&member.workspace_id, &row.sealed_token))
                .is_some(),
            team_name: row.team_name,
            connected_at: row.connected_at,
            extra_permissions: row
                .granted_scopes
                .into_iter()
                .filter(|scope| !PERMISSIONS.contains(&scope.as_str()))
                .collect(),
            last_attempt_at: last.as_ref().map(|last| last.at),
            last_failure: last.as_ref().and_then(|last| last.failure.clone()),
            last_status: last.map(|last| last.status),
        }),
        create_app_url: create_app_url(),
        can_save_secrets: seal.is_some(),
        can_change: can_change(state),
        access: member,
    })
}

#[utoipa::path(
    get, path = "/api/notifications/slack-messages", operation_id = "getSlackMessages",
    responses(
        (status = 200, description = "Whether members get their notices as direct Slack messages, and in which Slack workspace; never the token", body = SlackMessages),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Workspace administration access is required", body = ApiError),
        (status = 404, description = "Unavailable in this workspace", body = ApiError),
        (status = 500, description = "The setting could not be read", body = ApiError)
    )
)]
pub async fn read(
    State(state): State<AppState>,
    headers: HeaderMap,
    seal: Option<Extension<Arc<NotificationSeal>>>,
) -> Result<Json<SlackMessages>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    require_non_demo(&member)?;
    let response = view(&mut tx, &state, seal.as_deref().map(AsRef::as_ref), member).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(response))
}

/// Checks a token with Slack: a bot token that holds every permission the messages need.
async fn verify(
    token: &str,
    hooks: Option<&DestinationTestHooks>,
) -> Result<(Identity, Vec<String>), AppError> {
    let slack = Slack::new(token, hooks)
        .ok_or_else(|| AppError::service_unavailable(ErrorCode::SlackUnavailable))?;
    let (identity, granted): (Identity, _) = slack
        .call_once("auth.test", &Body::Form(&[]))
        .await
        .map_err(|error| {
        if error.is_access() {
            errors::conflict(ErrorCode::SlackTokenRefused)
        } else {
            AppError::service_unavailable(ErrorCode::SlackUnavailable)
        }
    })?;
    if identity.bot_id.is_none() || identity.team_id.trim().is_empty() {
        return Err(errors::conflict(ErrorCode::SlackTokenRefused));
    }
    if PERMISSIONS
        .iter()
        .any(|needed| !granted.iter().any(|scope| scope == needed))
    {
        return Err(errors::conflict(ErrorCode::SlackPermissionMissing));
    }
    Ok((identity, granted))
}

#[utoipa::path(
    put, path = "/api/notifications/slack-messages", operation_id = "putSlackMessages",
    request_body = SlackMessagesInput,
    responses(
        (status = 200, description = "Slack accepted the token; members can get their notices as direct messages", body = SlackMessages),
        (status = 400, description = "Not a Slack bot token", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Workspace administration access or request origin was refused", body = ApiError),
        (status = 404, description = "Unavailable in this workspace", body = ApiError),
        (status = 409, description = "Slack refused the token, a permission is missing, the server has no encryption secret, or this server cannot change it", body = ApiError),
        (status = 503, description = "Slack did not answer", body = ApiError)
    )
)]
pub async fn save(
    State(state): State<AppState>,
    headers: HeaderMap,
    seal: Option<Extension<Arc<NotificationSeal>>>,
    test_hooks: Option<Extension<DestinationTestHooks>>,
    payload: Result<Json<SlackMessagesInput>, JsonRejection>,
) -> Result<Json<SlackMessages>, AppError> {
    let member = access::current_member(&state, &headers).await?;
    require_non_demo(&member)?;
    require_changeable(&state)?;
    let Json(input) = payload.map_err(|_| errors::invalid())?;
    let typed = WipedString::new(input.token);
    let token = typed.as_str().trim();
    if !token.starts_with(BOT_TOKEN_PREFIX)
        || token.len() > MAX_TOKEN_LENGTH
        || !token.bytes().all(|byte| byte.is_ascii_graphic())
    {
        return Err(errors::invalid());
    }
    let Some(Extension(seal)) = seal else {
        return Err(errors::conflict(ErrorCode::EncryptionNotConfigured));
    };
    // Slack is asked with no transaction open.
    let hooks = test_hooks.map(|Extension(hooks)| hooks);
    let (identity, granted) = verify(token, hooks.as_ref()).await?;
    let sealed = seal.seal_slack_token(&member.workspace_id, token)?;

    let mut tx = state
        .pool
        .begin()
        .await
        .map_err(errors::database_unavailable)?;
    access::require_same_member(&mut tx, &state, &headers, &member).await?;
    sqlx::query(
        "INSERT INTO workspace_slack_messages
             (workspace_id, team_id, team_name, granted_scopes, sealed_token, connected_by_member_id)
         VALUES ($1, $2, $3, $4, $5, $6)
         ON CONFLICT (workspace_id) DO UPDATE
             SET team_id = EXCLUDED.team_id, team_name = EXCLUDED.team_name,
                 granted_scopes = EXCLUDED.granted_scopes, sealed_token = EXCLUDED.sealed_token,
                 connected_by_member_id = EXCLUDED.connected_by_member_id,
                 connected_at = CASE WHEN workspace_slack_messages.team_id = EXCLUDED.team_id
                     THEN workspace_slack_messages.connected_at ELSE statement_timestamp() END",
    )
    .bind(&member.workspace_id)
    .bind(&identity.team_id)
    .bind(&identity.team)
    .bind(&granted)
    .bind(sealed)
    .bind(&member.member_id)
    .execute(&mut *tx)
    .await
    .map_err(errors::database_input)?;
    access::event(
        &mut tx,
        &member.workspace_id,
        &member.member_id,
        EVENT_CONNECTED,
        None,
    )
    .await
    .map_err(errors::database_unavailable)?;
    let response = view(&mut tx, &state, Some(&seal), member).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(response))
}

#[utoipa::path(
    delete, path = "/api/notifications/slack-messages", operation_id = "deleteSlackMessages",
    responses(
        (status = 200, description = "The token is deleted; members get no more direct Slack messages", body = SlackMessages),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Workspace administration access or request origin was refused", body = ApiError),
        (status = 404, description = "Unavailable in this workspace", body = ApiError),
        (status = 409, description = "This server cannot change it", body = ApiError),
        (status = 500, description = "The token could not be deleted", body = ApiError)
    )
)]
pub async fn remove(
    State(state): State<AppState>,
    headers: HeaderMap,
    seal: Option<Extension<Arc<NotificationSeal>>>,
) -> Result<Json<SlackMessages>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    require_non_demo(&member)?;
    require_changeable(&state)?;
    let removed = sqlx::query("DELETE FROM workspace_slack_messages WHERE workspace_id = $1")
        .bind(&member.workspace_id)
        .execute(&mut *tx)
        .await
        .map_err(errors::database_unavailable)?
        .rows_affected();
    if removed > 0 {
        access::event(
            &mut tx,
            &member.workspace_id,
            &member.member_id,
            EVENT_REMOVED,
            None,
        )
        .await
        .map_err(errors::database_unavailable)?;
    }
    let response = view(&mut tx, &state, seal.as_deref().map(AsRef::as_ref), member).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(response))
}

#[utoipa::path(
    post, path = "/api/notifications/slack-messages/test", operation_id = "testSlackMessages",
    responses(
        (status = 202, description = "A test message to the signed-in administrator is queued; the delivery log says how it ended", body = NotificationDeliveryDetail),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Workspace administration access or request origin was refused", body = ApiError),
        (status = 404, description = "Unavailable in this workspace", body = ApiError),
        (status = 409, description = "Direct Slack messages are not set up, or collection is paused", body = ApiError),
        (status = 500, description = "The test message could not be queued", body = ApiError)
    )
)]
pub async fn test(
    State(state): State<AppState>,
    headers: HeaderMap,
    config: Option<Extension<Arc<Config>>>,
    seal: Option<Extension<Arc<NotificationSeal>>>,
    test_hooks: Option<Extension<DestinationTestHooks>>,
) -> Result<(StatusCode, Json<NotificationDeliveryDetail>), AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    require_non_demo(&member)?;
    if !connected(&mut tx, &member.workspace_id)
        .await
        .map_err(errors::database_unavailable)?
    {
        return Err(errors::conflict(ErrorCode::NotificationsNotConfigured));
    }
    let key =
        access::random_token().map_err(|_| AppError::internal(ErrorCode::AccessUnavailable))?;
    let id = store::enqueue(
        &mut tx,
        NewDelivery {
            workspace: &member.workspace_id,
            channel: SLACK_DIRECT,
            recipient: Some(&member.member_id),
            destination_id: None,
            destination_name_snapshot: None,
            retried_from_delivery_id: None,
            dedupe_key: format!("test:{key}:{SLACK_DIRECT}"),
            message: &Message::Test,
            suppressed: None,
            choice: None,
        },
    )
    .await
    .map_err(errors::database_unavailable)?
    .ok_or_else(errors::not_found)?;
    let delivery = store::get_delivery(&mut tx, &member.workspace_id, id)
        .await
        .map_err(errors::database_unavailable)?
        .ok_or_else(errors::not_found)?;
    tx.commit().await.map_err(errors::database_unavailable)?;

    let config = runtime_config(&state, config);
    worker::deliver_soon(
        state.pool.clone(),
        config,
        seal.map(|Extension(seal)| seal),
        member.workspace_id.clone(),
        test_hooks.map(|Extension(hooks)| hooks),
    );
    Ok((
        StatusCode::ACCEPTED,
        Json(NotificationDeliveryDetail {
            access: member,
            delivery,
        }),
    ))
}
