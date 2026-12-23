//! Tickets in the team's issue tracker, opened by a person from a failed test. It goes one way:
//! the member reads and edits the text, Open Compliance creates one issue in the one Linear team
//! or Jira project an administrator chose, keeps its link on the test and reads its status. A
//! ticket never changes a result: only a new collection that shows the fix passes the test.
//!
//! The connection has its own key, apart from the read-only connectors and from task sync.

use std::{sync::Arc, time::Duration};

use axum::{
    Extension, Json,
    extract::{
        Path, State,
        rejection::{JsonRejection, PathRejection},
    },
    http::{HeaderMap, StatusCode},
};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sqlx::{PgConnection, types::Json as DbJson};
use utoipa::ToSchema;

use crate::{
    ApiError, AppError, AppState, ErrorCode,
    access::{self, Member},
    connector_contract::{FailingResource, FindingUnit},
    errors,
    people::{PersonRef, person_json},
    secret_wipe::WipedString,
    server_secret::{self, EncryptionSecret, Purpose},
    test_catalog,
    test_catalog_view::{self, Viewer},
};
use open_compliance_controls::custom_tests::{
    conditions::Verdict, evaluate::Evaluation, source::Source,
};

mod names;
mod text;
mod tracker;

use tracker::{Created, Failure, NewIssue, Seen, Tracker};
pub use tracker::{IssueType, Origins, Provider, Target};

/// The OpenAPI tag the published contract groups these routes under.
const OPENAPI_TAG: &str = "test_tickets";

/// The Activity event a ticket records before its text leaves the server.
pub const REQUESTED: &str = "test_ticket_requested";

/// Jira's documented most characters of a summary; Linear takes more.
pub const TITLE_MAX: usize = 255;
/// Most characters of a description. Jira refuses more than 32,767.
pub const DESCRIPTION_MAX: usize = 10_000;
/// Longest key accepted; Atlassian's scoped tokens are the longest.
const TOKEN_MAX: usize = 4096;
/// Failing results one draft names; the rest are counted.
const DRAFT_RESULTS: usize = 20;
/// Resources one failing result names in a draft, of each kind; the rest are counted.
const DRAFT_NAMES: usize = 20;
/// A reservation older than this belongs to a server that stopped while it was sending.
const SENDING_SECONDS: f64 = 120.0;
/// How often the job reads the status of the tickets it follows.
const STATUS_INTERVAL: Duration = Duration::from_secs(900);
/// A ticket closed or in the trash is read until this long after it was opened, in case someone opens
/// it again.
const CLOSED_DAYS: i32 = 30;
/// Tickets one pass reads in one workspace, those tried longest ago first.
const STATUS_BATCH: i64 = 200;
/// Tickets in a row without an answer after which a pass takes the tracker to be down.
const STATUS_FAILURES: usize = 3;
/// Longest text the places of an account are searched by.
const SEARCH_MAX: usize = 200;
/// Longest identifier of a team, project or issue type.
const PLACE_ID_MAX: usize = 200;

/// Where the trackers answer and what seals their key. Only a test names its own.
pub struct Setup {
    pub origins: Origins,
    pub secret: Option<EncryptionSecret>,
}

impl Default for Setup {
    fn default() -> Self {
        Self {
            origins: Origins::default(),
            secret: server_secret::configure().ok().flatten(),
        }
    }
}

pub type GivenSetup = Option<Extension<Arc<Setup>>>;

fn setup(given: GivenSetup) -> Arc<Setup> {
    given.map_or_else(Arc::default, |Extension(setup)| setup)
}

impl From<Failure> for AppError {
    fn from(failure: Failure) -> Self {
        match failure {
            Failure::KeyRefused => errors::unprocessable(ErrorCode::TrackerKeyRefused),
            Failure::SiteUnknown => errors::unprocessable(ErrorCode::TrackerSiteUnknown),
            Failure::IssueRefused => errors::unprocessable(ErrorCode::TrackerIssueRefused),
            Failure::Unavailable => AppError::bad_gateway(ErrorCode::TrackerUnavailable),
            Failure::Unknown => AppError::bad_gateway(ErrorCode::TicketOutcomeUnknown),
        }
    }
}

#[derive(sqlx::FromRow)]
struct Connection {
    workspace_id: String,
    provider: Provider,
    account_id: String,
    account_name: String,
    account_email: Option<String>,
    target_id: String,
    target_name: String,
    issue_type_id: Option<String>,
    issue_type_name: Option<String>,
    sealed_token: Vec<u8>,
    key_refused_at: Option<DateTime<Utc>>,
}

fn aad(workspace: &str, provider: Provider, account: &str) -> Vec<u8> {
    format!(
        "ticket-connection/v1\0{workspace}\0{}\0{account}",
        provider.as_str()
    )
    .into_bytes()
}

impl Connection {
    async fn load(
        db: &mut PgConnection,
        workspace: &str,
        lock: bool,
    ) -> Result<Option<Self>, sqlx::Error> {
        sqlx::query_as(sqlx::AssertSqlSafe(format!(
            "SELECT workspace_id, provider, account_id, account_name, account_email, target_id,
                    target_name, issue_type_id, issue_type_name, sealed_token, key_refused_at
             FROM ticket_connections WHERE workspace_id = $1 {}",
            if lock { "FOR UPDATE" } else { "" }
        )))
        .bind(workspace)
        .fetch_optional(db)
        .await
    }

    /// The saved key, or nothing when the server's encryption secret no longer opens it.
    fn token(&self, setup: &Setup) -> Option<WipedString> {
        setup.secret.as_ref()?.open_for(
            Purpose::ConnectorSetting,
            &aad(&self.workspace_id, self.provider, &self.account_id),
            &self.sealed_token,
            |plain| {
                std::str::from_utf8(plain)
                    .ok()
                    .map(|token| WipedString::new(token.to_owned()))
            },
        )
    }

    fn tracker(&self, setup: &Setup) -> Result<Tracker, Failure> {
        let origins = &setup.origins;
        let token = self.token(setup).ok_or(Failure::KeyRefused)?;
        match self.provider {
            Provider::Linear => Tracker::linear(origins, token.as_str()),
            Provider::Jira => Tracker::jira(
                origins,
                &self.account_id,
                &self.account_name,
                self.account_email.as_deref().unwrap_or_default(),
                token.as_str(),
            ),
        }
    }

    fn destination(&self) -> Destination {
        Destination {
            provider: self.provider,
            account_id: self.account_id.clone(),
            account_name: self.account_name.clone(),
            target_id: self.target_id.clone(),
            target_name: self.target_name.clone(),
            issue_type_id: self.issue_type_id.clone(),
            issue_type_name: self.issue_type_name.clone(),
        }
    }

    fn holds(&self, ticket: &Ticket) -> bool {
        (self.provider, &self.account_id, &self.target_id)
            == (ticket.provider, &ticket.account_id, &ticket.target_id)
    }
}

/// Notes when the tracker first refused the saved key, or that it works again. A connection saved
/// meanwhile has another key and is left alone.
async fn note_key(
    db: &mut PgConnection,
    connection: &Connection,
    works: bool,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "UPDATE ticket_connections
         SET key_refused_at =
             CASE WHEN $3 THEN NULL ELSE COALESCE(key_refused_at, statement_timestamp()) END
         WHERE workspace_id = $1 AND sealed_token = $2 AND (key_refused_at IS NULL) <> $3",
    )
    .bind(&connection.workspace_id)
    .bind(&connection.sealed_token)
    .bind(works)
    .execute(db)
    .await
    .map(drop)
}

/// Where a ticket goes. The form that shows it sends it back with the text.
#[derive(Debug, Deserialize, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = TicketDestination)]
pub struct Destination {
    provider: Provider,
    account_id: String,
    /// The Linear workspace's name or the Jira site's host.
    account_name: String,
    target_id: String,
    /// The team or project, with its key.
    target_name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    issue_type_id: Option<String>,
    /// What the Jira issue will be; absent for Linear.
    #[serde(skip_serializing_if = "Option::is_none")]
    issue_type_name: Option<String>,
}

/// The connection as saved, without its key.
#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = TicketConnection)]
pub struct ConnectionView {
    #[serde(flatten)]
    destination: Destination,
    #[serde(skip_serializing_if = "Option::is_none")]
    account_email: Option<String>,
    /// False when the server cannot open the saved key (another encryption secret).
    readable: bool,
    /// When the tracker first refused the saved key, for example because it expired; absent while
    /// the key works.
    #[serde(skip_serializing_if = "Option::is_none")]
    key_refused_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = TicketSettings)]
pub struct Settings {
    access: Member,
    /// The server can seal a key (it has an encryption secret).
    can_save_secrets: bool,
    /// False on the example, demo and read-only servers, which connect no real account.
    can_change: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    connection: Option<ConnectionView>,
    /// Tickets not closed in the tracker yet, which removing the connection stops following.
    open_tickets: i64,
}

/// What opens the tracker: a key, and for Jira the site and the account it belongs to.
#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = TicketAccount)]
pub struct AccountInput {
    provider: Provider,
    /// A Linear API key or a Jira API token. Leave it out to keep the saved one, which works only
    /// for the same provider, site and email.
    #[schema(write_only)]
    token: Option<String>,
    /// The Jira site, such as `example.atlassian.net`.
    site: Option<String>,
    /// The email of the Atlassian account the token belongs to.
    email: Option<String>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = TicketTargets)]
pub struct Targets {
    access: Member,
    account_name: String,
    /// The teams or projects the key can create issues in.
    targets: Vec<Target>,
    /// There are more than are listed, so the person searches for the one they need.
    incomplete: bool,
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = FindTicketTargets)]
pub struct TargetsInput {
    account: AccountInput,
    /// Lists only the Jira projects whose name or key contains this.
    search: Option<String>,
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = SaveTicketConnection)]
pub struct SaveInput {
    account: AccountInput,
    target_id: String,
    /// Required for Jira.
    issue_type_id: Option<String>,
}

fn changeable(state: &AppState) -> bool {
    !(state.access.approval_example || state.access.read_only || state.access.public_demo)
}

fn require_changeable(state: &AppState) -> Result<(), AppError> {
    state.access.require_single_workspace()?;
    if changeable(state) {
        Ok(())
    } else {
        Err(errors::conflict(ErrorCode::ConnectorUnavailable))
    }
}

async fn settings(
    db: &mut PgConnection,
    state: &AppState,
    setup: &Setup,
    member: Member,
) -> Result<Settings, AppError> {
    let connection = Connection::load(db, &member.workspace_id, false)
        .await
        .map_err(errors::database_unavailable)?;
    let open_tickets = sqlx::query_scalar(
        "SELECT count(*) FROM test_tickets WHERE workspace_id = $1 AND state = 'open'",
    )
    .bind(&member.workspace_id)
    .fetch_one(db)
    .await
    .map_err(errors::database_unavailable)?;
    Ok(Settings {
        access: member,
        can_save_secrets: setup.secret.is_some(),
        can_change: changeable(state),
        connection: connection.map(|connection| ConnectionView {
            readable: connection.token(setup).is_some(),
            destination: connection.destination(),
            key_refused_at: connection.key_refused_at,
            account_email: connection.account_email,
        }),
        open_tickets,
    })
}

/// A key and the tracker it opens, checked for shape only.
struct Opened {
    tracker: Tracker,
    token: WipedString,
    email: Option<String>,
}

/// Opens the account the form names, with the entered key or the saved one. The saved key is used
/// only where it was saved for, so it can never be sent to another site or account.
async fn open_account(
    state: &AppState,
    setup: &Setup,
    workspace: &str,
    input: AccountInput,
) -> Result<Opened, AppError> {
    let origins = &setup.origins;
    let entered = input
        .token
        .map(WipedString::new)
        .map(|token| WipedString::new(token.as_str().trim().to_owned()))
        .filter(|token| !token.is_empty());
    if entered.as_ref().is_some_and(|token| {
        token.len() > TOKEN_MAX || !token.as_bytes().iter().all(u8::is_ascii_graphic)
    }) {
        return Err(errors::invalid());
    }
    let place = match input.provider {
        Provider::Linear if input.site.is_none() && input.email.is_none() => None,
        Provider::Linear => return Err(errors::invalid()),
        Provider::Jira => {
            let site = input.site.as_deref().and_then(tracker::jira_site);
            let email = input.email.map(|email| email.trim().to_owned());
            Some(
                site.zip(email.filter(|email| tracker::valid_email(email)))
                    .ok_or_else(errors::invalid)?,
            )
        }
    };
    let saved = match entered {
        Some(_) => None,
        None => {
            let mut db = state
                .pool
                .acquire()
                .await
                .map_err(errors::database_unavailable)?;
            Connection::load(&mut db, workspace, false)
                .await
                .map_err(errors::database_unavailable)?
                .filter(|saved| {
                    saved.provider == input.provider
                        && place.as_ref().is_none_or(|(site, email)| {
                            saved.account_name == *site
                                && saved.account_email.as_ref() == Some(email)
                        })
                })
        }
    };
    let token = match entered {
        Some(token) => token,
        None => saved
            .as_ref()
            .and_then(|saved| saved.token(setup))
            .ok_or_else(errors::invalid)?,
    };
    let (tracker, email) = match place {
        None => (Tracker::linear(origins, token.as_str())?, None),
        Some((site, email)) => {
            let cloud = match &saved {
                Some(saved) => saved.account_id.clone(),
                None => tracker::cloud_id(origins, &site).await?,
            };
            (
                Tracker::jira(origins, &cloud, &site, &email, token.as_str())?,
                Some(email),
            )
        }
    };
    Ok(Opened {
        tracker,
        token,
        email,
    })
}

#[utoipa::path(
    get, path = "/api/ticket-connection", operation_id = "readTicketConnection",
    tag = OPENAPI_TAG,
    responses(
        (status = 200, description = "Where tickets from failed tests go, without the key", body = Settings),
        (status = 401, description = "A session is required", body = ApiError),
        (status = 403, description = "Administrator access is required", body = ApiError),
        (status = 404, description = "Unavailable on this server", body = ApiError)
    )
)]
pub async fn read_connection(
    State(state): State<AppState>,
    given: GivenSetup,
    headers: HeaderMap,
) -> Result<Json<Settings>, AppError> {
    state.access.require_single_workspace()?;
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let setup = setup(given);
    let settings = settings(&mut tx, &state, &setup, member).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(settings))
}

#[utoipa::path(
    post, path = "/api/ticket-connection/targets", operation_id = "listTicketTargets",
    tag = OPENAPI_TAG,
    request_body = TargetsInput,
    responses(
        (status = 200, description = "The teams or projects the key can create issues in. Nothing is saved", body = Targets),
        (status = 400, description = "A value is missing or malformed, or no saved key fits it", body = ApiError),
        (status = 401, description = "A session is required", body = ApiError),
        (status = 403, description = "Administrator access or request origin was refused", body = ApiError),
        (status = 404, description = "Unavailable on this server", body = ApiError),
        (status = 409, description = "This server connects no real account", body = ApiError),
        (status = 422, description = "tracker_key_refused: the tracker refused the key; tracker_site_unknown: no Jira site has the address", body = ApiError),
        (status = 502, description = "tracker_unavailable: the tracker did not answer", body = ApiError)
    )
)]
pub async fn list_targets(
    State(state): State<AppState>,
    given: GivenSetup,
    headers: HeaderMap,
    payload: Result<Json<TargetsInput>, JsonRejection>,
) -> Result<Json<Targets>, AppError> {
    let member = access::current_member(&state, &headers).await?;
    require_changeable(&state)?;
    let Json(input) = payload.map_err(|_| errors::invalid())?;
    let search = input.search.as_deref().map(str::trim);
    if search.is_some_and(|text| text.chars().count() > SEARCH_MAX) {
        return Err(errors::invalid());
    }
    let opened = open_account(&state, &setup(given), &member.workspace_id, input.account).await?;
    let account = opened
        .tracker
        .account(search.filter(|text| !text.is_empty()))
        .await?;
    Ok(Json(Targets {
        access: member,
        account_name: account.name,
        targets: account.targets,
        incomplete: account.incomplete,
    }))
}

/// Stops following the tickets of `workspace` that may be open anywhere but in the place it is
/// connected to now.
async fn unfollow(db: &mut PgConnection, workspace: &str) -> Result<(), AppError> {
    sqlx::query(
        "UPDATE test_tickets ticket SET state = 'unfollowed'
         WHERE workspace_id = $1 AND state IN ('open', 'not_visible') AND NOT EXISTS (
             SELECT 1 FROM ticket_connections now
             WHERE (now.workspace_id, now.provider, now.account_id, now.target_id)
                 = (ticket.workspace_id, ticket.provider, ticket.account_id, ticket.target_id))",
    )
    .bind(workspace)
    .execute(db)
    .await
    .map(drop)
    .map_err(errors::database_unavailable)
}

async fn record_change(db: &mut PgConnection, member: &Member) -> Result<(), AppError> {
    access::event(
        db,
        &member.workspace_id,
        &member.member_id,
        "connector_settings_saved",
        None,
    )
    .await
    .map_err(errors::database_unavailable)
}

#[utoipa::path(
    put, path = "/api/ticket-connection", operation_id = "saveTicketConnection",
    tag = OPENAPI_TAG,
    request_body = SaveInput,
    responses(
        (status = 200, description = "Saved after the tracker confirmed the team or project", body = Settings),
        (status = 400, description = "A value is missing or malformed, or the key cannot create issues in that team or project", body = ApiError),
        (status = 401, description = "A session is required", body = ApiError),
        (status = 403, description = "Administrator access or request origin was refused", body = ApiError),
        (status = 404, description = "Unavailable on this server", body = ApiError),
        (status = 409, description = "The server has no encryption secret, or connects no real account", body = ApiError),
        (status = 422, description = "tracker_key_refused: the tracker refused the key; tracker_site_unknown: no Jira site has the address", body = ApiError),
        (status = 502, description = "tracker_unavailable: the tracker did not answer", body = ApiError)
    )
)]
pub async fn save_connection(
    State(state): State<AppState>,
    given: GivenSetup,
    headers: HeaderMap,
    payload: Result<Json<SaveInput>, JsonRejection>,
) -> Result<Json<Settings>, AppError> {
    let member = access::current_member(&state, &headers).await?;
    require_changeable(&state)?;
    let Json(input) = payload.map_err(|_| errors::invalid())?;
    let setup = setup(given);
    let secret = setup
        .secret
        .as_ref()
        .ok_or_else(|| errors::conflict(ErrorCode::EncryptionNotConfigured))?;
    let provider = input.account.provider;
    let workspace = member.workspace_id.clone();
    if input.target_id.is_empty()
        || input.target_id.len() > PLACE_ID_MAX
        || !input
            .target_id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
    {
        return Err(errors::invalid());
    }
    let opened = open_account(&state, &setup, &workspace, input.account).await?;
    let account = opened.tracker.place(&input.target_id).await?;
    let target = account
        .targets
        .into_iter()
        .find(|target| target.id == input.target_id)
        .ok_or_else(errors::invalid)?;
    let issue_type = match (provider, input.issue_type_id) {
        (Provider::Linear, None) => None,
        (Provider::Jira, Some(id)) => Some(
            target
                .issue_types
                .into_iter()
                .find(|kind| kind.id == id)
                .ok_or_else(errors::invalid)?,
        ),
        _ => return Err(errors::invalid()),
    };
    let sealed = secret
        .seal_for(
            Purpose::ConnectorSetting,
            &aad(&workspace, provider, &account.id),
            opened.token.as_bytes(),
        )
        .map_err(|_| errors::conflict(ErrorCode::EncryptionNotConfigured))?;

    let mut tx = state
        .pool
        .begin()
        .await
        .map_err(errors::database_unavailable)?;
    access::require_same_member(&mut tx, &state, &headers, &member).await?;
    sqlx::query(
        "INSERT INTO ticket_connections (workspace_id, provider, account_id, account_name,
             account_email, target_id, target_name, issue_type_id, issue_type_name, sealed_token,
             updated_by_member_id)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
         ON CONFLICT (workspace_id) DO UPDATE SET
             provider = $2, account_id = $3, account_name = $4, account_email = $5,
             target_id = $6, target_name = $7, issue_type_id = $8, issue_type_name = $9,
             sealed_token = $10, key_refused_at = NULL, updated_by_member_id = $11, updated_at = statement_timestamp()",
    )
    .bind(&workspace)
    .bind(provider.as_str())
    .bind(&account.id)
    .bind(&account.name)
    .bind(&opened.email)
    .bind(&target.id)
    .bind(
        format!("{} ({})", target.name, target.key)
            .chars()
            .take(TARGET_NAME_MAX)
            .collect::<String>(),
    )
    .bind(issue_type.as_ref().map(|kind| &kind.id))
    .bind(issue_type.as_ref().map(|kind| &kind.name))
    .bind(sealed)
    .bind(&member.member_id)
    .execute(&mut *tx)
    .await
    .map_err(errors::database_input)?;
    unfollow(&mut tx, &workspace).await?;
    record_change(&mut tx, &member).await?;
    let settings = settings(&mut tx, &state, &setup, member).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(settings))
}

/// Longest team or project name kept, with its key, in characters.
const TARGET_NAME_MAX: usize = 200;

#[utoipa::path(
    delete, path = "/api/ticket-connection", operation_id = "removeTicketConnection",
    tag = OPENAPI_TAG,
    responses(
        (status = 200, description = "Removed with its key. Tickets already opened stay in the tracker and keep their link here, and their status is no longer read", body = Settings),
        (status = 401, description = "A session is required", body = ApiError),
        (status = 403, description = "Administrator access or request origin was refused", body = ApiError),
        (status = 404, description = "Unavailable on this server", body = ApiError),
        (status = 409, description = "This server connects no real account", body = ApiError)
    )
)]
pub async fn remove_connection(
    State(state): State<AppState>,
    given: GivenSetup,
    headers: HeaderMap,
) -> Result<Json<Settings>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    require_changeable(&state)?;
    let setup = setup(given);
    let removed = sqlx::query("DELETE FROM ticket_connections WHERE workspace_id = $1")
        .bind(&member.workspace_id)
        .execute(&mut *tx)
        .await
        .map_err(errors::database_unavailable)?
        .rows_affected();
    if removed > 0 {
        unfollow(&mut tx, &member.workspace_id).await?;
        record_change(&mut tx, &member).await?;
    }
    let settings = settings(&mut tx, &state, &setup, member).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(settings))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, ToSchema, sqlx::Type)]
#[serde(rename_all = "snake_case")]
#[sqlx(type_name = "text", rename_all = "snake_case")]
#[schema(as = TestTicketState)]
pub enum TicketState {
    /// The tracker never answered, so it may exist there; it has no link.
    Unconfirmed,
    Open,
    /// Done, cancelled or a duplicate in the tracker. It says nothing about the test.
    Closed,
    /// In the tracker's trash.
    Removed,
    /// The tracker does not show it to the key: it may be deleted, moved or hidden. It is read
    /// again, so it can come back.
    NotVisible,
    /// Its connection was removed or now goes elsewhere, so its status is no longer read.
    Unfollowed,
}

impl TicketState {
    /// Whether the ticket may still be open in the tracker without anyone here knowing, so another
    /// one is opened only when the person says so.
    fn may_exist(self) -> bool {
        matches!(
            self,
            Self::Unconfirmed | Self::NotVisible | Self::Unfollowed
        )
    }
}

/// The latest ticket opened from a test.
#[derive(Debug, Serialize, ToSchema, sqlx::FromRow)]
#[serde(rename_all = "camelCase")]
#[schema(as = TestTicket)]
pub struct Ticket {
    #[serde(skip)]
    id: String,
    #[serde(skip)]
    account_id: String,
    #[serde(skip)]
    target_id: String,
    #[serde(skip)]
    remote_id: Option<String>,
    provider: Provider,
    /// As the tracker numbers it, such as `ENG-123`; null while `unconfirmed`.
    #[schema(required = true)]
    key: Option<String>,
    #[schema(required = true)]
    url: Option<String>,
    state: TicketState,
    /// The status as the tracker names it; null until it was read.
    #[schema(required = true)]
    status_name: Option<String>,
    #[schema(required = true)]
    status_read_at: Option<DateTime<Utc>>,
    #[schema(value_type = PersonRef)]
    opened_by: DbJson<PersonRef>,
    opened_at: DateTime<Utc>,
}

/// The table is named in full: inside the person's subqueries a bare `workspace_id` would be their
/// own column, and so match the same member ID in every workspace.
fn ticket_columns() -> String {
    format!(
        "id::text AS id, account_id, target_id, remote_id, provider, remote_key AS key, url, state,
         status_name, status_read_at, {} AS opened_by, opened_at",
        person_json(
            "test_tickets.workspace_id",
            "test_tickets.opened_by_member_id"
        )
    )
}

async fn latest_ticket(
    db: &mut PgConnection,
    workspace: &str,
    rule_id: &str,
) -> Result<Option<Ticket>, AppError> {
    sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT {} FROM test_tickets
         WHERE workspace_id = $1 AND rule_id = $2 AND state <> 'sending'
         ORDER BY opened_at DESC, id DESC LIMIT 1",
        ticket_columns()
    )))
    .bind(workspace)
    .bind(rule_id)
    .fetch_optional(db)
    .await
    .map_err(errors::database_unavailable)
}

/// A test's ticket, and where the next one would go.
#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = TestTicketView)]
pub struct TicketView {
    access: Member,
    rule_id: String,
    #[schema(required = true)]
    ticket: Option<Ticket>,
    /// Null while no tracker is connected.
    #[schema(required = true)]
    destination: Option<Destination>,
    /// An administrator can connect a tracker on this server.
    can_connect: bool,
}

/// A test of this release or of this workspace, in use.
enum Test {
    Shipped(&'static test_catalog::CatalogRule),
    Custom {
        title: String,
        description: String,
        passes_when: String,
    },
}

async fn test(db: &mut PgConnection, workspace: &str, rule_id: &str) -> Result<Test, AppError> {
    if let Some(rule) = test_catalog::find(test_catalog::SHIPPED, rule_id) {
        return Ok(Test::Shipped(rule));
    }
    let custom: Option<(String, String, String)> = sqlx::query_as(
        "SELECT title, description, passes_when FROM custom_rules
         WHERE workspace_id = $1 AND id = $2",
    )
    .bind(workspace)
    .bind(rule_id)
    .fetch_optional(db)
    .await
    .map_err(errors::database_unavailable)?;
    custom
        .map(|(title, description, passes_when)| Test::Custom {
            title,
            description,
            passes_when,
        })
        .ok_or_else(errors::not_found)
}

#[utoipa::path(
    get, path = "/api/test-catalog/{ruleId}/ticket", operation_id = "readTestTicket",
    tag = OPENAPI_TAG,
    params(("ruleId" = String, Path, description = "The test's or custom rule's identifier")),
    responses(
        (status = 200, description = "The latest ticket opened from the test with the status last read, and where a new one would go", body = TicketView),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "The role may not read tickets", body = ApiError),
        (status = 404, description = "Unknown test", body = ApiError),
        (status = 500, description = "The ticket could not be read", body = ApiError)
    )
)]
pub async fn read(
    State(state): State<AppState>,
    headers: HeaderMap,
    path: Result<Path<String>, PathRejection>,
) -> Result<Json<TicketView>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Path(rule_id) = path.map_err(|_| errors::not_found())?;
    test(&mut tx, &member.workspace_id, &rule_id).await?;
    let view = ticket_view(&mut tx, &state, member, rule_id).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(view))
}

async fn ticket_view(
    db: &mut PgConnection,
    state: &AppState,
    member: Member,
    rule_id: String,
) -> Result<TicketView, AppError> {
    let ticket = latest_ticket(db, &member.workspace_id, &rule_id).await?;
    let destination = Connection::load(db, &member.workspace_id, false)
        .await
        .map_err(errors::database_unavailable)?
        .map(|connection| connection.destination());
    Ok(TicketView {
        access: member,
        rule_id,
        ticket,
        destination,
        can_connect: changeable(state) && !state.access.multi_workspace,
    })
}

/// One failing result of a test: an account, repository or subject, and what fails in it.
#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = TicketFailure)]
pub struct Failing {
    /// The account, repository or subject the test read.
    name: String,
    /// Whether `name` may identify a person, so a ticket leaves it out unless the member adds it.
    name_may_identify: bool,
    /// The failing resources the result names that are known not to be people.
    resources: Vec<String>,
    /// Those that are, or may be, people, accounts or a person's devices. A ticket counts them and
    /// leaves their names out unless the member adds them.
    may_identify: Vec<String>,
    /// Failing resources beyond those named.
    more: usize,
    /// What the result says, when it names no resource. It may name people, too.
    #[serde(skip_serializing_if = "Option::is_none")]
    detail: Option<String>,
    checked_at: DateTime<Utc>,
}

/// What a ticket would say, for the person to read and change before anything is sent.
#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = TicketDraft)]
pub struct Draft {
    access: Member,
    rule_id: String,
    title: String,
    /// What the test checks.
    checks: String,
    /// How to fix it, or for a custom test what makes it pass.
    how_to_fix: String,
    failing: Vec<Failing>,
    /// Failing results beyond those listed.
    more_results: usize,
    destination: Destination,
}

/// The part of a recorded finding a ticket uses.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Finding {
    unit: FindingUnit,
    failing: usize,
    item_labels: Vec<String>,
}

#[derive(sqlx::FromRow)]
struct FailingRow {
    name: String,
    description: String,
    finding: Option<DbJson<Finding>>,
    failing_resources: Option<DbJson<Vec<FailingResource>>>,
    /// A result reported by the team's own script, about whatever it calls its subject.
    reported: bool,
    evaluation: Option<DbJson<Evaluation>>,
    source: Option<DbJson<Source>>,
    checked_at: DateTime<Utc>,
}

impl From<FailingRow> for Failing {
    fn from(row: FailingRow) -> Self {
        let listed = row.failing_resources.map_or_else(Vec::new, |json| json.0);
        let (mut resources, mut may_identify, mut more) = match (row.evaluation, row.finding) {
            (Some(DbJson(evaluation)), _) => {
                let named: Vec<String> = evaluation
                    .resources
                    .into_iter()
                    .filter(|resource| resource.verdict == Verdict::Failed)
                    .map(|resource| resource.name)
                    .collect();
                let more = evaluation.failed.saturating_sub(named.len());
                let harmless = row
                    .source
                    .is_some_and(|DbJson(source)| names::harmless_source(source));
                let (resources, may_identify) = names::split(named, harmless);
                (resources, may_identify, more)
            }
            // The complete list says what each resource is; a finding only names a sample.
            (None, _) if !listed.is_empty() => {
                let (harmless, held): (Vec<_>, Vec<_>) =
                    listed.into_iter().partition(names::harmless);
                let named = |list: Vec<FailingResource>| {
                    list.into_iter().map(|resource| resource.name).collect()
                };
                (named(harmless), named(held), 0)
            }
            (None, Some(DbJson(finding))) => {
                let more = finding.failing.saturating_sub(finding.item_labels.len());
                let (resources, may_identify) =
                    names::split(finding.item_labels, names::harmless_unit(finding.unit));
                (resources, may_identify, more)
            }
            (None, None) => (Vec::new(), Vec::new(), 0),
        };
        for named in [&mut resources, &mut may_identify] {
            more += named.len().saturating_sub(DRAFT_NAMES);
            named.truncate(DRAFT_NAMES);
        }
        Self {
            name_may_identify: row.reported || row.name.contains('@'),
            detail: (resources.is_empty()
                && may_identify.is_empty()
                && !row.description.trim().is_empty())
            .then(|| row.description.trim().to_owned()),
            name: row.name,
            resources,
            may_identify,
            more,
            checked_at: row.checked_at,
        }
    }
}

/// The latest result of the test in each place it reads, where that result failed: the same
/// results the test's page shows as failed.
async fn failing(
    db: &mut PgConnection,
    state: &AppState,
    workspace: &str,
    rule_id: &str,
    test: &Test,
) -> Result<Vec<Failing>, sqlx::Error> {
    let checks: Vec<String> = match test {
        Test::Shipped(rule) => {
            let installation = crate::github_routes::connection(state)
                .filter(|connection| connection.workspace() == workspace)
                .map(|connection| connection.installation_id());
            test_catalog_view::failed_checks(
                db,
                Viewer {
                    workspace,
                    reviewer: None,
                },
                installation,
                rule,
            )
            .await?
        }
        Test::Custom { .. } => {
            sqlx::query_scalar(
                "SELECT latest.check_id FROM (
                     SELECT DISTINCT ON (record.subject COLLATE \"C\") record.check_id, checks.status
                     FROM custom_rule_results record
                     JOIN checks ON (checks.workspace_id, checks.id)
                                  = (record.workspace_id, record.check_id)
                       AND checks.tombstoned_at IS NULL
                     JOIN custom_rules rule
                       ON (rule.workspace_id, rule.id) = (record.workspace_id, record.rule_id)
                      AND rule.retired_at IS NULL
                     WHERE record.workspace_id = $1 AND record.rule_id = $2
                     ORDER BY record.subject COLLATE \"C\", checks.checked_at DESC, checks.id DESC
                 ) latest
                 WHERE latest.status = 'failed'",
            )
            .bind(workspace)
            .bind(rule_id)
            .fetch_all(&mut *db)
            .await?
        }
    };
    let rows: Vec<FailingRow> = sqlx::query_as(
        "SELECT COALESCE(custom.subject, record.target_name, checks.repository) AS name,
                checks.description, record.record->'finding' AS finding,
                record.record->'failingResources' AS failing_resources,
                custom.check_id IS NOT NULL AND custom.evaluation IS NULL AS reported,
                custom.evaluation, version.conditions->'source' AS source, checks.checked_at
         FROM checks
         LEFT JOIN connector_check_records record
           ON (record.workspace_id, record.check_id) = (checks.workspace_id, checks.id)
         LEFT JOIN custom_rule_results custom
           ON (custom.workspace_id, custom.check_id) = (checks.workspace_id, checks.id)
         LEFT JOIN custom_rule_versions version
           ON (version.workspace_id, version.rule_id, version.version)
            = (custom.workspace_id, custom.rule_id, custom.rule_version)
         WHERE checks.workspace_id = $1 AND checks.id = ANY($2)
         ORDER BY name, checks.id",
    )
    .bind(workspace)
    .bind(&checks)
    .fetch_all(db)
    .await?;
    Ok(rows.into_iter().map(Failing::from).collect())
}

/// The connection to send with, and the failing results that allow it.
async fn sendable(
    db: &mut PgConnection,
    state: &AppState,
    workspace: &str,
    rule_id: &str,
) -> Result<(Connection, Test, Vec<Failing>), AppError> {
    let test = test(db, workspace, rule_id).await?;
    let connection = Connection::load(db, workspace, false)
        .await
        .map_err(errors::database_unavailable)?
        .ok_or_else(|| errors::conflict(ErrorCode::TicketsNotConnected))?;
    let failing = failing(db, state, workspace, rule_id, &test)
        .await
        .map_err(errors::database_unavailable)?;
    if failing.is_empty() {
        return Err(errors::conflict(ErrorCode::TestNotFailing));
    }
    Ok((connection, test, failing))
}

#[utoipa::path(
    get, path = "/api/test-catalog/{ruleId}/ticket/draft", operation_id = "draftTestTicket",
    tag = OPENAPI_TAG,
    params(("ruleId" = String, Path, description = "The test's or custom rule's identifier")),
    responses(
        (status = 200, description = "What a ticket for the test's failing results would say. Nothing is sent", body = Draft),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Program management is required", body = ApiError),
        (status = 404, description = "Unknown test", body = ApiError),
        (status = 409, description = "tickets_not_connected: no tracker is connected; test_not_failing: the latest results do not fail", body = ApiError),
        (status = 500, description = "The results could not be read", body = ApiError)
    )
)]
pub async fn draft(
    State(state): State<AppState>,
    headers: HeaderMap,
    path: Result<Path<String>, PathRejection>,
) -> Result<Json<Draft>, AppError> {
    state.access.require_single_workspace()?;
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Path(rule_id) = path.map_err(|_| errors::not_found())?;
    let (connection, test, mut failing) =
        sendable(&mut tx, &state, &member.workspace_id, &rule_id).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    let more_results = failing.len().saturating_sub(DRAFT_RESULTS);
    failing.truncate(DRAFT_RESULTS);
    let (title, checks, how_to_fix) = match test {
        Test::Shipped(rule) => (
            rule.rule.title.to_owned(),
            rule.versions[0].checks.to_owned(),
            rule.how_to_fix.to_owned(),
        ),
        Test::Custom {
            title,
            description,
            passes_when,
        } => (title, description, passes_when),
    };
    Ok(Json(Draft {
        access: member,
        rule_id,
        title,
        checks,
        how_to_fix,
        failing,
        more_results,
        destination: connection.destination(),
    }))
}

/// The text exactly as the person approved it.
#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = OpenTestTicket)]
pub struct OpenInput {
    /// One line, at most 255 characters.
    title: String,
    /// Plain text, at most 10,000 characters: a paragraph per line, and `- ` starts a list item.
    description: String,
    /// Where the form said the ticket goes. The server sends nothing anywhere else.
    destination: Destination,
    /// The person knows the last ticket may still exist and opens another one.
    #[serde(default)]
    another: bool,
}

fn checked(input: &OpenInput) -> Result<(String, String), AppError> {
    let title = input.title.trim().to_owned();
    let description = input.description.trim().to_owned();
    let printable = |text: &str, multiline: bool| {
        !text
            .chars()
            .any(|ch| ch.is_control() && !(multiline && matches!(ch, '\n' | '\r' | '\t')))
    };
    if title.is_empty()
        || title.chars().count() > TITLE_MAX
        || !printable(&title, false)
        || description.is_empty()
        || description.chars().count() > DESCRIPTION_MAX
        || !printable(&description, true)
    {
        return Err(errors::invalid());
    }
    Ok((title, description))
}

/// Writes what the tracker says about a ticket now. A ticket opened again while a newer one is
/// open stays as it was: a test follows one open ticket. One seen in the trash and then not at all
/// is gone.
async fn record_status(
    db: &mut PgConnection,
    ticket: &str,
    seen: Seen<tracker::Status>,
) -> Result<(), sqlx::Error> {
    let (state, name) = match seen {
        Seen::Trashed => (TicketState::Removed, None),
        Seen::Hidden => (TicketState::NotVisible, None),
        Seen::Issue(status) if status.closed => (TicketState::Closed, status.name),
        Seen::Issue(status) => (TicketState::Open, status.name),
    };
    sqlx::query(
        "UPDATE test_tickets ticket
         SET state = CASE WHEN state = 'removed' AND $2 = 'not_visible' THEN state ELSE $2 END,
             status_name = COALESCE($3, status_name),
             status_read_at = statement_timestamp()
         WHERE id = $1::uuid AND state <> 'unfollowed'
           AND ($2 <> 'open' OR state = 'open' OR NOT EXISTS (
               SELECT 1 FROM test_tickets newer
               WHERE (newer.workspace_id, newer.rule_id) = (ticket.workspace_id, ticket.rule_id)
                 AND newer.id <> ticket.id AND newer.state IN ('sending', 'open')))",
    )
    .bind(ticket)
    .bind(state)
    .bind(name)
    .execute(db)
    .await
    .map(drop)
}

/// Keeps the link of a ticket the tracker created. It is followed only while the workspace is
/// still connected to the place it was sent to.
async fn keep_link(
    db: &mut PgConnection,
    workspace: &str,
    ticket: &str,
    created: &Created,
) -> Result<(), AppError> {
    // Held until the end of the transaction, so a connection saved now sees this ticket.
    Connection::load(db, workspace, true)
        .await
        .map_err(errors::database_unavailable)?;
    let status = created.status.as_ref();
    sqlx::query(
        "UPDATE test_tickets
         SET state = $2, remote_id = $3, remote_key = $4, url = $5, status_name = $6,
             status_read_at = CASE WHEN $7 THEN statement_timestamp() END
         WHERE id = $1::uuid AND state IN ('sending', 'unconfirmed')",
    )
    .bind(ticket)
    .bind(if status.is_some_and(|status| status.closed) {
        TicketState::Closed
    } else {
        TicketState::Open
    })
    .bind(&created.id)
    .bind(&created.key)
    .bind(&created.url)
    .bind(status.and_then(|status| status.name.as_ref()))
    .bind(status.is_some())
    .execute(&mut *db)
    .await
    .map_err(errors::database_unavailable)?;
    unfollow(db, workspace).await
}

/// A ticket still being sent after [`SENDING_SECONDS`] belongs to a server that stopped: nobody
/// knows whether the tracker created it.
async fn expire_sending(db: &mut PgConnection, workspace: &str) -> Result<(), sqlx::Error> {
    sqlx::query(
        "UPDATE test_tickets SET state = 'unconfirmed'
         WHERE workspace_id = $1 AND state = 'sending'
           AND opened_at < statement_timestamp() - make_interval(secs => $2)",
    )
    .bind(workspace)
    .bind(SENDING_SECONDS)
    .execute(db)
    .await
    .map(drop)
}

#[utoipa::path(
    post, path = "/api/test-catalog/{ruleId}/ticket", operation_id = "openTestTicket",
    tag = OPENAPI_TAG,
    params(("ruleId" = String, Path, description = "The test's or custom rule's identifier")),
    request_body = OpenInput,
    responses(
        (status = 201, description = "The ticket was created in the connected tracker with exactly this text, and its link is kept on the test", body = TicketView),
        (status = 400, description = "Invalid title or description", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Program management or request origin was refused", body = ApiError),
        (status = 404, description = "Unknown test", body = ApiError),
        (status = 409, description = "tickets_not_connected: no tracker is connected, or tickets now go somewhere else than `destination`; test_not_failing: the latest results do not fail; ticket_already_open: the test's ticket is not closed yet; ticket_may_exist: the last ticket may still be open, so `another` must say that a second one is wanted; connector_unavailable: this server connects no real account", body = ApiError),
        (status = 422, description = "tracker_key_refused: the tracker refused the key; tracker_issue_refused: it refused the issue, for example for a field the project requires", body = ApiError),
        (status = 500, description = "The ticket could not be recorded", body = ApiError),
        (status = 502, description = "tracker_unavailable: nothing was created; ticket_outcome_unknown: the tracker did not answer, so the ticket may exist", body = ApiError)
    )
)]
pub async fn open(
    State(state): State<AppState>,
    given: GivenSetup,
    headers: HeaderMap,
    path: Result<Path<String>, PathRejection>,
    payload: Result<Json<OpenInput>, JsonRejection>,
) -> Result<(StatusCode, Json<TicketView>), AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    require_changeable(&state)?;
    let Path(rule_id) = path.map_err(|_| errors::not_found())?;
    let Json(input) = payload.map_err(|_| errors::invalid())?;
    let (title, description) = checked(&input)?;
    let workspace = member.workspace_id.clone();
    let (connection, _, _) = sendable(&mut tx, &state, &workspace, &rule_id).await?;
    // The text goes where the person saw it would, or nowhere.
    if connection.destination() != input.destination {
        return Err(errors::conflict(ErrorCode::TicketsNotConnected));
    }
    expire_sending(&mut tx, &workspace)
        .await
        .map_err(errors::database_unavailable)?;
    let previous = latest_ticket(&mut tx, &workspace, &rule_id).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;

    // The saved status can be minutes old, so the tracker is asked whether the last ticket is
    // still open before another one is made.
    let tracker = connection.tracker(&setup(given))?;
    let asked = match &previous {
        Some(ticket) if connection.holds(ticket) => ask(&tracker, ticket).await,
        _ => Ok(None),
    };
    let asked = match asked {
        Ok(asked) => asked,
        Err(failure) => {
            note_failure(&state, &connection, failure).await?;
            return Err(failure.into());
        }
    };

    let mut tx = state
        .pool
        .begin()
        .await
        .map_err(errors::database_unavailable)?;
    access::require_same_member(&mut tx, &state, &headers, &member).await?;
    let unchanged = Connection::load(&mut tx, &workspace, true)
        .await
        .map_err(errors::database_unavailable)?
        .is_some_and(|now| {
            now.sealed_token == connection.sealed_token && now.destination() == input.destination
        });
    if !unchanged {
        return Err(errors::conflict(ErrorCode::TicketsNotConnected));
    }
    if let (Some(ticket), Some(asked)) = (&previous, asked) {
        match asked {
            Asked::Status(seen) => record_status(&mut tx, &ticket.id, seen)
                .await
                .map_err(errors::database_unavailable)?,
            Asked::Recovered(created) => {
                keep_link(&mut tx, &workspace, &ticket.id, &created).await?;
            }
        }
    }
    let refused = match latest_ticket(&mut tx, &workspace, &rule_id).await? {
        Some(ticket) if ticket.state == TicketState::Open => Some(ErrorCode::TicketAlreadyOpen),
        Some(ticket) if ticket.state.may_exist() && !input.another => {
            Some(ErrorCode::TicketMayExist)
        }
        _ => None,
    };
    if let Some(code) = refused {
        // What the tracker just said is kept.
        tx.commit().await.map_err(errors::database_unavailable)?;
        return Err(errors::conflict(code));
    }
    let id: Option<String> = sqlx::query_scalar(
        "INSERT INTO test_tickets
             (workspace_id, rule_id, provider, account_id, target_id, opened_by_member_id)
         VALUES ($1, $2, $3, $4, $5, $6) ON CONFLICT DO NOTHING RETURNING id::text",
    )
    .bind(&workspace)
    .bind(&rule_id)
    .bind(connection.provider.as_str())
    .bind(&connection.account_id)
    .bind(&connection.target_id)
    .bind(&member.member_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;
    let id = id.ok_or_else(|| errors::conflict(ErrorCode::TicketAlreadyOpen))?;
    // Activity keeps who sent it and from which test, also when the tracker never answers.
    sqlx::query(
        "INSERT INTO access_events (workspace_id, member_id, kind, sync_record)
         VALUES ($1, $2, $3, $4)",
    )
    .bind(&workspace)
    .bind(&member.member_id)
    .bind(REQUESTED)
    .bind(&rule_id)
    .execute(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;
    tx.commit().await.map_err(errors::database_unavailable)?;

    // From here on the work finishes even if the browser goes away: a ticket that was created
    // must not lose its link.
    let finish = tokio::spawn(async move {
        let sent = tracker
            .create(&NewIssue {
                id: &id,
                target_id: &connection.target_id,
                issue_type_id: connection.issue_type_id.as_deref(),
                title: &title,
                description: &description,
            })
            .await;
        // The reservation above was the authorised write; this records what came of it.
        let mut tx = state
            .pool
            .begin()
            .await
            .map_err(errors::database_unavailable)?;
        let created = match sent {
            Ok(created) => created,
            Err(failure) => {
                // Without an answer the row stays, so the next person is asked before a second one.
                sqlx::query(if failure == Failure::Unknown {
                    "UPDATE test_tickets SET state = 'unconfirmed'
                     WHERE id = $1::uuid AND state = 'sending'"
                } else {
                    "DELETE FROM test_tickets
                     WHERE id = $1::uuid AND state IN ('sending', 'unconfirmed')"
                })
                .bind(&id)
                .execute(&mut *tx)
                .await
                .map_err(errors::database_unavailable)?;
                tx.commit().await.map_err(errors::database_unavailable)?;
                note_failure(&state, &connection, failure).await?;
                return Err(failure.into());
            }
        };
        keep_link(&mut tx, &member.workspace_id, &id, &created).await?;
        // The link is kept first: a failure to read the answer back must not lose it.
        tx.commit().await.map_err(errors::database_unavailable)?;
        let mut db = state
            .pool
            .acquire()
            .await
            .map_err(errors::database_unavailable)?;
        let view = ticket_view(&mut db, &state, member, rule_id).await?;
        Ok((StatusCode::CREATED, Json(view)))
    });
    finish
        .await
        .map_err(|_| AppError::internal(ErrorCode::TicketOutcomeUnknown))?
}

/// What the tracker said about a ticket.
enum Asked {
    Status(Seen<tracker::Status>),
    /// A ticket whose answer was lost was created after all.
    Recovered(Created),
}

async fn ask(tracker: &Tracker, ticket: &Ticket) -> Result<Option<Asked>, Failure> {
    match &ticket.remote_id {
        None => Ok(tracker.recover(&ticket.id).await?.map(Asked::Recovered)),
        Some(remote) => tracker
            .status(remote, &ticket.target_id)
            .await
            .map(|seen| Some(Asked::Status(seen))),
    }
}

/// Shows administrators a key the tracker refuses.
async fn note_failure(
    state: &AppState,
    connection: &Connection,
    failure: Failure,
) -> Result<(), AppError> {
    if failure != Failure::KeyRefused {
        return Ok(());
    }
    let mut db = state
        .pool
        .acquire()
        .await
        .map_err(errors::database_unavailable)?;
    note_key(&mut db, connection, false)
        .await
        .map_err(errors::database_unavailable)
}

/// Reads the status of the tickets it follows, every few minutes.
pub async fn run(state: AppState) {
    let setup = Setup::default();
    let mut tick = tokio::time::interval(STATUS_INTERVAL);
    loop {
        tick.tick().await;
        if let Err(error) = read_statuses(&state, &setup).await {
            tracing::warn!(?error, "Ticket statuses could not be read");
        }
    }
}

/// One pass of [`run`]: whether each connection's key still works, then the latest ticket of each
/// test, while it may be open or was opened lately.
pub async fn read_statuses(state: &AppState, setup: &Setup) -> Result<(), AppError> {
    if !changeable(state) || state.access.multi_workspace {
        return Ok(());
    }
    if open_compliance_core::installation_identity::is_paused(&state.pool)
        .await
        .map_err(errors::database_unavailable)?
    {
        return Ok(());
    }
    let workspaces: Vec<String> =
        sqlx::query_scalar("SELECT workspace_id FROM ticket_connections ORDER BY workspace_id")
            .fetch_all(&state.pool)
            .await
            .map_err(errors::database_unavailable)?;
    for workspace in workspaces {
        // One workspace's error must not keep the others from their ticket statuses.
        if let Err(error) = read_workspace(state, setup, &workspace).await {
            tracing::warn!(
                ?error,
                workspace,
                "A workspace's ticket statuses could not be read"
            );
        }
    }
    Ok(())
}

async fn read_workspace(state: &AppState, setup: &Setup, workspace: &str) -> Result<(), AppError> {
    let connect = || async {
        state
            .pool
            .acquire()
            .await
            .map_err(errors::database_unavailable)
    };
    let mut db = connect().await?;
    expire_sending(&mut db, workspace)
        .await
        .map_err(errors::database_unavailable)?;
    let Some(connection) = Connection::load(&mut db, workspace, false)
        .await
        .map_err(errors::database_unavailable)?
    else {
        return Ok(());
    };
    // The Tickets tab says when the server cannot open the key.
    let Ok(tracker) = connection.tracker(setup) else {
        return Ok(());
    };
    drop(db);
    match tracker.check(&connection.target_id).await {
        Ok(()) => {
            note_key(&mut *connect().await?, &connection, true)
                .await
                .map_err(errors::database_unavailable)?;
        }
        Err(failure) => {
            tracing::warn!(?failure, "The issue tracker did not accept the ticket key");
            return note_failure(state, &connection, failure).await;
        }
    }
    let due: Vec<Ticket> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT {} FROM test_tickets
         WHERE id IN (
             SELECT DISTINCT ON (rule_id) id FROM test_tickets
             WHERE workspace_id = $1 AND state <> 'sending'
             ORDER BY rule_id, opened_at DESC, id DESC)
           AND (provider, account_id, target_id) = ($2, $3, $4)
           AND (state IN ('open', 'not_visible') OR (state IN ('closed', 'removed', 'unconfirmed')
                AND opened_at > statement_timestamp() - make_interval(days => $5)))
         ORDER BY status_tried_at NULLS FIRST, id
         LIMIT $6",
        ticket_columns()
    )))
    .bind(workspace)
    .bind(connection.provider.as_str())
    .bind(&connection.account_id)
    .bind(&connection.target_id)
    .bind(CLOSED_DAYS)
    .bind(STATUS_BATCH)
    .fetch_all(&mut *connect().await?)
    .await
    .map_err(errors::database_unavailable)?;
    let mut failures = 0;
    for ticket in due {
        let asked = ask(&tracker, &ticket).await;
        let mut tx = state
            .pool
            .begin()
            .await
            .map_err(errors::database_unavailable)?;
        // The connection is locked before the ticket, as saving a connection does.
        Connection::load(&mut tx, workspace, true)
            .await
            .map_err(errors::database_unavailable)?;
        sqlx::query(
            "UPDATE test_tickets SET status_tried_at = statement_timestamp() WHERE id = $1::uuid",
        )
        .bind(&ticket.id)
        .execute(&mut *tx)
        .await
        .map_err(errors::database_unavailable)?;
        match asked {
            Ok(asked) => {
                failures = 0;
                match asked {
                    Some(Asked::Status(seen)) => record_status(&mut tx, &ticket.id, seen)
                        .await
                        .map_err(errors::database_unavailable)?,
                    Some(Asked::Recovered(created)) => {
                        keep_link(&mut tx, workspace, &ticket.id, &created).await?;
                    }
                    None => {}
                }
            }
            // One ticket's failure leaves the others; the page says when a status was last read.
            Err(failure) => {
                tracing::warn!(?failure, "The issue tracker did not give a ticket's status");
                failures += 1;
            }
        }
        tx.commit().await.map_err(errors::database_unavailable)?;
        if failures >= STATUS_FAILURES {
            break;
        }
    }
    Ok(())
}
