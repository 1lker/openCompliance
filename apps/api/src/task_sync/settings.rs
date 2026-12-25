//! Task sync an administrator sets up in the app instead of the server's JSON file. The write
//! credential and the signing secret are sealed with the server encryption secret and never sent
//! back; the people mapping and the linked records are read back as saved. A save reloads the
//! running integration. When `OPEN_COMPLIANCE_TASK_SYNC_CONFIG_FILE` is set the file stays the
//! only source and the app shows it read-only.

use super::{Author, Config, Link, Slack, Tracker, refused_members};
use crate::{
    ApiError, AppError, AppState, ErrorCode,
    access::{self, Member},
    errors,
    members::store::beyond_rights,
};
use axum::{
    Json,
    extract::{Path, State, rejection::JsonRejection},
    http::HeaderMap,
};
use chrono::{DateTime, Utc};
use open_compliance_core::{
    people::{PersonRef, person_sql},
    server_secret::{self, EncryptionSecret, Purpose},
    validation::stated,
};
use serde::{Deserialize, Serialize};
use sqlx::{PgConnection, types::Json as Stored};
use std::collections::{HashMap, HashSet};
use utoipa::ToSchema;

const PROVIDERS: [&str; 3] = ["linear", "asana", "slack"];
const MAX_USERS: usize = 500;
const MAX_LINKS: usize = 500;
const MAX_TEXT: usize = 200;
const MAX_SECRET: usize = 4096;

/// Where the running configuration comes from.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = TaskSyncSource)]
pub enum Source {
    /// The server's JSON file sets it; the app cannot change it.
    File,
    /// An administrator saves it in the app.
    App,
}

/// One provider user mapped to one member.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = TaskSyncUser)]
pub struct UserPair {
    /// The provider's immutable user ID.
    remote: String,
    member_id: String,
}

/// One provider user and the member they act as.
#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = TaskSyncMappedUser)]
pub struct UserView {
    remote: String,
    member: PersonRef,
}

/// Whether a linked pair agrees in both systems.
#[derive(Clone, Copy, Debug, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = TaskSyncLinkState)]
pub enum LinkState {
    /// No sync cycle has agreed on this pair yet.
    Waiting,
    InSync,
    /// Writes are paused until both systems agree again.
    Conflict,
}

/// One local record paired with one remote record.
#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = TaskSyncLink)]
pub struct LinkView {
    /// `task` for a free-form task, `action` for a corrective action.
    kind: String,
    id: i64,
    remote: String,
    /// The local record's title; absent when the record no longer exists.
    #[serde(skip_serializing_if = "Option::is_none")]
    title: Option<String>,
    state: LinkState,
}

/// An open free-form task or corrective action an administrator can link to a tracker.
#[derive(Debug, Serialize, ToSchema, sqlx::FromRow)]
#[serde(rename_all = "camelCase")]
#[schema(as = TaskSyncRecord)]
pub struct Linkable {
    kind: String,
    id: i64,
    title: String,
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = TaskSyncLinkInput)]
pub struct LinkInput {
    kind: String,
    id: i64,
    remote: String,
}

/// A tracker (Linear or Asana) as saved, without its credential and signing secret.
#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = TaskSyncTracker)]
pub struct TrackerView {
    /// Linear's workflow state for open work.
    #[serde(skip_serializing_if = "Option::is_none")]
    open_state: Option<String>,
    /// Linear's workflow state for completed work.
    #[serde(skip_serializing_if = "Option::is_none")]
    done_state: Option<String>,
    users: Vec<UserView>,
    links: Vec<LinkView>,
    /// False when the server could not open the saved secrets (another encryption secret).
    readable: bool,
    /// True when somebody mapped here is refused until an administrator who may manage them saves
    /// this again with its signing secret.
    save_again: bool,
    /// When it was last saved in the app; absent when the server's file sets it.
    #[serde(skip_serializing_if = "Option::is_none")]
    updated_at: Option<DateTime<Utc>>,
}

/// Slack commands as saved, without the signing secret.
#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = TaskSyncSlack)]
pub struct SlackView {
    team: String,
    users: Vec<UserView>,
    readable: bool,
    /// True when somebody mapped here is refused until an administrator who may manage them saves
    /// this again with its signing secret.
    save_again: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    updated_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = TaskSyncSettings)]
pub struct Settings {
    access: Member,
    source: Source,
    /// The server can seal secrets (it has an encryption secret).
    can_save_secrets: bool,
    /// An administrator can change the set-up here: no file sets it and this is not an example
    /// or demo server.
    can_change: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    linear: Option<TrackerView>,
    #[serde(skip_serializing_if = "Option::is_none")]
    asana: Option<TrackerView>,
    #[serde(skip_serializing_if = "Option::is_none")]
    slack: Option<SlackView>,
    /// The open tasks and corrective actions that can be linked, newest first, at most 500.
    linkable: Vec<Linkable>,
}

/// One provider's set-up. Omit `token` or `secret` to keep the saved one.
#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = TaskSyncSave)]
pub struct SaveRequest {
    /// The credential that may update linked records (Linear or Asana).
    #[schema(write_only)]
    token: Option<String>,
    /// The webhook or app signing secret.
    #[schema(write_only)]
    secret: Option<String>,
    open_state: Option<String>,
    done_state: Option<String>,
    /// The Slack team the command is installed in.
    team: Option<String>,
    #[schema(max_items = 500)]
    users: Vec<UserPair>,
    #[serde(default)]
    #[schema(max_items = 500)]
    links: Vec<LinkInput>,
    /// The provider's `updatedAt` as it was read, null when it was not set up. If someone saved it since, nothing is
    /// saved and the answer is `revision_changed`.
    #[serde(default, deserialize_with = "stated")]
    #[schema(value_type = Option<DateTime<Utc>>, required = false)]
    expected_updated_at: Option<Option<DateTime<Utc>>>,
}

#[derive(sqlx::FromRow)]
struct Row {
    workspace_id: String,
    provider: String,
    sealed_token: Option<Vec<u8>>,
    sealed_secret: Vec<u8>,
    open_state: Option<String>,
    done_state: Option<String>,
    team: Option<String>,
    users: Stored<HashMap<String, String>>,
    links: Stored<Vec<Link>>,
    updated_by_member_id: String,
    saved_by_administrator: bool,
    signing_set_by_member_id: Option<String>,
    signing_set_by_administrator: bool,
    updated_at: DateTime<Utc>,
}

const COLUMNS: &str = "workspace_id, provider, sealed_token, sealed_secret, open_state, done_state, team, users, links, updated_by_member_id, saved_by_administrator, signing_set_by_member_id, signing_set_by_administrator, updated_at";

fn encryption_secret() -> Option<EncryptionSecret> {
    server_secret::configure().ok().flatten()
}

fn aad(workspace: &str, provider: &str, field: &str) -> Vec<u8> {
    format!("task-sync/v1\0{workspace}\0{provider}\0{field}").into_bytes()
}

fn open(secret: &EncryptionSecret, row: &Row, field: &str, sealed: &[u8]) -> Option<String> {
    secret.open_for(
        Purpose::ConnectorSetting,
        &aad(&row.workspace_id, &row.provider, field),
        sealed,
        |plain| std::str::from_utf8(plain).ok().map(str::to_owned),
    )
}

impl Row {
    fn authors(&self) -> Vec<Author> {
        vec![
            Author {
                member_id: Some(self.updated_by_member_id.clone()),
                administrator: self.saved_by_administrator,
            },
            Author {
                member_id: self.signing_set_by_member_id.clone(),
                administrator: self.signing_set_by_administrator,
            },
        ]
    }

    /// Whether somebody mapped here is refused until this is saved again with its signing secret.
    async fn save_again(&self, db: &mut PgConnection) -> Result<bool, AppError> {
        let mapped: Vec<&str> = self.users.0.values().map(String::as_str).collect();
        let refused = refused_members(db, &self.workspace_id, &mapped, &self.authors())
            .await
            .map_err(errors::database_unavailable)?;
        Ok(!refused.is_empty())
    }

    fn readable(&self, secret: Option<&EncryptionSecret>) -> bool {
        secret.is_some_and(|secret| {
            open(secret, self, "secret", &self.sealed_secret).is_some()
                && self
                    .sealed_token
                    .as_ref()
                    .is_none_or(|sealed| open(secret, self, "token", sealed).is_some())
        })
    }

    /// The row as the running integration reads it, or nothing when a secret does not open.
    fn into_config(self, secret: &EncryptionSecret) -> Option<Config> {
        let signing = open(secret, &self, "secret", &self.sealed_secret)?;
        let authors = self.authors();
        let mut config = Config {
            workspace: self.workspace_id.clone(),
            slack: None,
            linear: None,
            asana: None,
        };
        if self.provider == "slack" {
            config.slack = Some(Slack {
                team: self.team?,
                secret: signing,
                users: self.users.0,
                authors,
            });
        } else {
            let token = open(secret, &self, "token", self.sealed_token.as_ref()?)?;
            let tracker = Some(Tracker {
                token,
                secret: signing,
                users: self.users.0,
                links: self.links.0,
                open: self.open_state,
                done: self.done_state,
                authors,
            });
            if self.provider == "linear" {
                config.linear = tracker;
            } else {
                config.asana = tracker;
            }
        }
        config.valid().then_some(config)
    }
}

/// The configuration saved in the app, for the one workspace that set it up. A provider whose
/// secrets do not open or whose saved values no longer hold is left out, and reported.
pub(super) async fn load(state: &AppState) -> Result<Option<Config>, sqlx::Error> {
    if state.access.multi_workspace {
        return Ok(None);
    }
    let rows: Vec<Row> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT {COLUMNS} FROM task_sync_settings ORDER BY workspace_id, provider"
    )))
    .fetch_all(&state.pool)
    .await?;
    let Some(workspace) = rows.first().map(|row| row.workspace_id.clone()) else {
        return Ok(None);
    };
    if rows.iter().any(|row| row.workspace_id != workspace) {
        tracing::warn!("Task sync disabled: more than one workspace saved a configuration");
        return Ok(None);
    }
    // A secret file that cannot be read right now is a failed read: the caller keeps the last
    // configuration. Only a server without an encryption secret turns the integration off.
    let Some(secret) = server_secret::configure().map_err(sqlx::Error::Io)? else {
        tracing::warn!("Task sync disabled: no encryption secret opens the saved configuration");
        return Ok(None);
    };
    let mut config = Config {
        workspace,
        slack: None,
        linear: None,
        asana: None,
    };
    for row in rows {
        let provider = row.provider.clone();
        match row.into_config(&secret) {
            Some(one) => {
                config.slack = one.slack.or(config.slack);
                config.linear = one.linear.or(config.linear);
                config.asana = one.asana.or(config.asana);
            }
            None => tracing::warn!(
                provider,
                "Task sync provider disabled: saved configuration is not usable"
            ),
        }
    }
    let any = config.slack.is_some() || config.linear.is_some() || config.asana.is_some();
    Ok(any.then_some(config))
}

async fn user_views(
    db: &mut PgConnection,
    workspace: &str,
    users: &HashMap<String, String>,
) -> Result<Vec<UserView>, AppError> {
    let (remotes, members): (Vec<&str>, Vec<&str>) = users
        .iter()
        .map(|(remote, member)| (remote.as_str(), member.as_str()))
        .unzip();
    let rows: Vec<(String, Stored<PersonRef>)> = sqlx::query_as(concat!(
        "SELECT m.remote, ",
        person_sql!("$1", "m.member"),
        " FROM unnest($2::text[], $3::text[]) AS m(remote, member) ORDER BY m.member, m.remote"
    ))
    .bind(workspace)
    .bind(remotes)
    .bind(members)
    .fetch_all(db)
    .await
    .map_err(errors::database_unavailable)?;
    Ok(rows
        .into_iter()
        .map(|(remote, Stored(member))| UserView { remote, member })
        .collect())
}

async fn link_views(
    db: &mut PgConnection,
    workspace: &str,
    provider: &str,
    links: &[Link],
) -> Result<Vec<LinkView>, AppError> {
    let kinds: Vec<&str> = links.iter().map(|l| l.kind.as_str()).collect();
    let ids: Vec<i64> = links.iter().map(|l| l.id).collect();
    let remotes: Vec<&str> = links.iter().map(|l| l.remote.as_str()).collect();
    type Found = (String, i64, String, Option<String>, Option<bool>);
    let rows: Vec<Found> = sqlx::query_as(
        "SELECT l.kind, l.id, l.remote,
                CASE WHEN l.kind = 'task'
                     THEN (SELECT title FROM ad_hoc_tasks WHERE workspace_id = $1 AND id = l.id)
                     ELSE (SELECT title FROM nonconformity_revisions
                            WHERE workspace_id = $1 AND nonconformity_id = l.id
                            ORDER BY revision DESC LIMIT 1) END,
                (SELECT conflict FROM task_sync_links s
                  WHERE s.workspace_id = $1 AND s.provider = $2 AND s.remote_id = l.remote
                    AND s.record_kind = l.kind AND s.record_id = l.id)
           FROM unnest($3::text[], $4::bigint[], $5::text[]) WITH ORDINALITY AS l(kind, id, remote, position)
          ORDER BY l.position",
    )
    .bind(workspace)
    .bind(provider)
    .bind(kinds)
    .bind(ids)
    .bind(remotes)
    .fetch_all(db)
    .await
    .map_err(errors::database_unavailable)?;
    Ok(rows
        .into_iter()
        .map(|(kind, id, remote, title, conflict)| LinkView {
            kind,
            id,
            remote,
            title,
            state: match conflict {
                None => LinkState::Waiting,
                Some(false) => LinkState::InSync,
                Some(true) => LinkState::Conflict,
            },
        })
        .collect())
}

async fn rows(db: &mut PgConnection, workspace: &str) -> Result<Vec<Row>, AppError> {
    sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT {COLUMNS} FROM task_sync_settings WHERE workspace_id = $1 ORDER BY provider"
    )))
    .bind(workspace)
    .fetch_all(db)
    .await
    .map_err(errors::database_unavailable)
}

async fn view(
    db: &mut PgConnection,
    state: &AppState,
    member: Member,
) -> Result<Settings, AppError> {
    let workspace = member.workspace_id.clone();
    let secret = encryption_secret();
    let linkable = sqlx::query_as(
        "SELECT kind, id, title FROM (
            SELECT 'task' AS kind, id, title FROM ad_hoc_tasks
             WHERE workspace_id = $1 AND outcome IS NULL
            UNION ALL
            SELECT 'action', nonconformity_id, title FROM (
                SELECT DISTINCT ON (nonconformity_id) * FROM nonconformity_revisions
                 WHERE workspace_id = $1 ORDER BY nonconformity_id, revision DESC) latest
             WHERE status = 'open') open_work
          ORDER BY kind DESC, id DESC LIMIT 500",
    )
    .bind(&workspace)
    .fetch_all(&mut *db)
    .await
    .map_err(errors::database_unavailable)?;
    let mut settings = Settings {
        access: member,
        source: Source::App,
        can_save_secrets: secret.is_some(),
        can_change: require_changeable(state).is_ok(),
        linear: None,
        asana: None,
        slack: None,
        linkable,
    };
    if super::from_file() {
        settings.source = Source::File;
        // The file names its own workspace; another workspace sees nothing of it.
        let Some(config) = super::live().filter(|config| config.workspace == workspace) else {
            return Ok(settings);
        };
        for (provider, tracker) in [("linear", &config.linear), ("asana", &config.asana)] {
            let Some(t) = tracker else { continue };
            let tracker = Some(TrackerView {
                open_state: t.open.clone(),
                done_state: t.done.clone(),
                users: user_views(db, &workspace, &t.users).await?,
                links: link_views(db, &workspace, provider, &t.links).await?,
                readable: true,
                save_again: false,
                updated_at: None,
            });
            if provider == "linear" {
                settings.linear = tracker;
            } else {
                settings.asana = tracker;
            }
        }
        if let Some(s) = &config.slack {
            settings.slack = Some(SlackView {
                team: s.team.clone(),
                users: user_views(db, &workspace, &s.users).await?,
                readable: true,
                save_again: false,
                updated_at: None,
            });
        }
        return Ok(settings);
    }
    for row in rows(db, &workspace).await? {
        let readable = row.readable(secret.as_ref());
        let save_again = row.save_again(db).await?;
        if row.provider == "slack" {
            settings.slack = Some(SlackView {
                team: row.team.unwrap_or_default(),
                users: user_views(db, &workspace, &row.users.0).await?,
                readable,
                save_again,
                updated_at: Some(row.updated_at),
            });
            continue;
        }
        let tracker = Some(TrackerView {
            links: link_views(db, &workspace, &row.provider, &row.links.0).await?,
            open_state: row.open_state,
            done_state: row.done_state,
            users: user_views(db, &workspace, &row.users.0).await?,
            readable,
            save_again,
            updated_at: Some(row.updated_at),
        });
        if row.provider == "linear" {
            settings.linear = tracker;
        } else {
            settings.asana = tracker;
        }
    }
    Ok(settings)
}

/// The app never changes the set-up on the example or public demo servers, or one a file sets.
fn require_changeable(state: &AppState) -> Result<(), AppError> {
    if state.access.approval_example || state.access.read_only || state.access.public_demo {
        return Err(errors::conflict(ErrorCode::ConnectorUnavailable));
    }
    if super::from_file() {
        return Err(errors::conflict(
            ErrorCode::ConnectorSettingSetByEnvironment,
        ));
    }
    Ok(())
}

fn provider(name: &str) -> Result<&'static str, AppError> {
    PROVIDERS
        .into_iter()
        .find(|known| *known == name)
        .ok_or_else(errors::not_found)
}

/// One line of printable text within `max` characters, or nothing.
fn line(value: Option<String>, max: usize) -> Result<Option<String>, AppError> {
    let Some(value) = value else { return Ok(None) };
    let value = value.trim();
    if value.is_empty() {
        return Ok(None);
    }
    if value.len() > max || value.chars().any(char::is_control) {
        return Err(errors::invalid());
    }
    Ok(Some(value.to_owned()))
}

#[utoipa::path(
    get,
    path = "/api/task-sync-settings",
    operation_id = "readTaskSyncSettings",
    responses(
        (status = 200, description = "The task sync set-up without credentials or signing secrets, and whether each linked pair agrees", body = Settings),
        (status = 401, description = "A session is required", body = ApiError),
        (status = 403, description = "Administrator access is required", body = ApiError),
        (status = 404, description = "Unavailable in public demo mode or on a server that hosts several workspaces", body = ApiError)
    )
)]
pub(crate) async fn read(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<Settings>, AppError> {
    state.access.require_single_workspace()?;
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let settings = view(&mut tx, &state, member).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(settings))
}

#[utoipa::path(
    put,
    path = "/api/task-sync-settings/{provider}",
    operation_id = "saveTaskSyncSettings",
    params(("provider" = String, Path, description = "linear, asana or slack")),
    request_body = SaveRequest,
    responses(
        (status = 200, description = "Saved; the running integration reads it at once", body = Settings),
        (status = 400, description = "A value is missing, too long or repeated, a member is unknown, or a linked record does not exist", body = ApiError),
        (status = 401, description = "A session is required", body = ApiError),
        (status = 403, description = "Administrator access or request origin was refused", body = ApiError),
        (status = 404, description = "No such provider, or unavailable on this server", body = ApiError),
        (status = 409, description = "The server's file sets task sync, the server has no encryption secret, this server cannot change it, somebody saved it since expectedUpdatedAt (revision_changed), a mapped member has more permissions than the caller (member_has_more_rights), or than whoever entered the signing secret this save would keep (connector_secret_required)", body = ApiError)
    )
)]
pub(crate) async fn save(
    State(state): State<AppState>,
    Path(provider_name): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<SaveRequest>, JsonRejection>,
) -> Result<Json<Settings>, AppError> {
    state.access.require_single_workspace()?;
    state.access.require_origin(&headers)?;
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let provider = provider(&provider_name)?;
    require_changeable(&state)?;
    let Json(input) = payload.map_err(|_| errors::invalid())?;
    let workspace = member.workspace_id.clone();
    let tracker = provider != "slack";
    if input.users.len() > MAX_USERS || input.links.len() > MAX_LINKS {
        return Err(errors::invalid());
    }

    let mut users = HashMap::new();
    for pair in input.users {
        let remote = line(Some(pair.remote), MAX_TEXT)?.ok_or_else(errors::invalid)?;
        if users.insert(remote, pair.member_id).is_some() {
            return Err(errors::invalid());
        }
    }
    let links: Vec<Link> = if tracker {
        input
            .links
            .into_iter()
            .map(|l| {
                Ok(Link {
                    remote: line(Some(l.remote), MAX_TEXT)?.ok_or_else(errors::invalid)?,
                    kind: l.kind,
                    id: l.id,
                })
            })
            .collect::<Result<_, AppError>>()?
    } else if input.links.is_empty() {
        Vec::new()
    } else {
        return Err(errors::invalid());
    };
    let open_state = line(input.open_state, MAX_TEXT)?.filter(|_| provider == "linear");
    let done_state = line(input.done_state, MAX_TEXT)?.filter(|_| provider == "linear");
    let team = line(input.team, MAX_TEXT)?.filter(|_| !tracker);
    let token = line(input.token, MAX_SECRET)?.filter(|_| tracker);
    let signing = line(input.secret, MAX_SECRET)?;

    type Saved = (
        Option<Vec<u8>>,
        Vec<u8>,
        sqlx::types::Json<HashMap<String, String>>,
        sqlx::types::Json<Vec<Link>>,
        Option<String>,
        bool,
        DateTime<Utc>,
    );
    let current: Option<Saved> = sqlx::query_as(
        "SELECT sealed_token, sealed_secret, users, links, signing_set_by_member_id,
                signing_set_by_administrator, updated_at
           FROM task_sync_settings
          WHERE workspace_id = $1 AND provider = $2 FOR UPDATE",
    )
    .bind(&workspace)
    .bind(provider)
    .fetch_optional(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;
    let updated_at = current.as_ref().map(|(.., updated_at)| *updated_at);
    if input
        .expected_updated_at
        .is_some_and(|read| read != updated_at)
    {
        return Err(errors::conflict(ErrorCode::RevisionChanged));
    }
    let caller = Author {
        member_id: Some(member.member_id.clone()),
        administrator: member.has_administrator_preset(),
    };
    let (kept_token, kept_secret, saved_users, saved_links, secret_author) = match current {
        Some((token, secret, users, links, member_id, administrator, _)) => {
            let author = Author {
                member_id,
                administrator,
            };
            (token, Some(secret), users.0, links.0, author)
        }
        None => (None, None, HashMap::new(), Vec::new(), caller.clone()),
    };
    // A saved secret the current encryption secret no longer opens cannot be kept: it has to be
    // entered again, or the save would succeed and the integration would stay off.
    let opens = |field: &str, sealed: &Vec<u8>| {
        encryption_secret().is_some_and(|secret| {
            secret
                .open_for(
                    Purpose::ConnectorSetting,
                    &aad(&workspace, provider, field),
                    sealed,
                    |plain| Some(plain.len()),
                )
                .is_some()
        })
    };
    let kept_token = kept_token.filter(|sealed| opens("token", sealed));
    let kept_secret = kept_secret.filter(|sealed| opens("secret", sealed));
    // A secret that is not sent again stays as saved; a first save needs each one.
    if (signing.is_none() && kept_secret.is_none())
        || (tracker && token.is_none() && kept_token.is_none())
    {
        return Err(errors::invalid());
    }

    // The running integration's own rules decide whether the values hold; a kept secret was
    // checked when it was saved.
    const KEPT: &str = "kept-as-saved-secret";
    let mut candidate = Config {
        workspace: workspace.clone(),
        slack: None,
        linear: None,
        asana: None,
    };
    if tracker {
        let checked = Some(Tracker {
            token: token.clone().unwrap_or_else(|| KEPT.into()),
            secret: signing.clone().unwrap_or_else(|| KEPT.into()),
            users: users.clone(),
            links: links.clone(),
            open: open_state.clone(),
            done: done_state.clone(),
            authors: Vec::new(),
        });
        if provider == "linear" {
            candidate.linear = checked;
        } else {
            candidate.asana = checked;
        }
    } else {
        candidate.slack = Some(Slack {
            team: team.clone().ok_or_else(errors::invalid)?,
            secret: signing.clone().unwrap_or_else(|| KEPT.into()),
            users: users.clone(),
            authors: Vec::new(),
        });
    }
    if !candidate.holds(true) {
        return Err(errors::invalid());
    }

    // Only what this save adds is checked against the workspace: a person who has since left or
    // a record that is gone must not block every later save, and can still be removed here.
    let members: Vec<&str> = users
        .iter()
        .filter(|(remote, member)| saved_users.get(*remote) != Some(*member))
        .map(|(_, member)| member.as_str())
        .collect();
    let known: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM workspace_members WHERE workspace_id = $1 AND member_id = ANY($2)",
    )
    .bind(&workspace)
    .bind(&members)
    .fetch_one(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;
    if known != members.iter().collect::<HashSet<_>>().len() as i64 {
        return Err(errors::invalid());
    }
    // The whole mapping is compared, also the part this save leaves as it was.
    let mapped: Vec<&str> = users.values().map(String::as_str).collect();
    if !beyond_rights(&mut tx, &workspace, &mapped, &member)
        .await
        .map_err(errors::database_unavailable)?
        .is_empty()
    {
        return Err(errors::conflict(ErrorCode::MemberHasMoreRights));
    }
    // So is who entered the signing secret, when this save keeps it: whoever knows it speaks for
    // everybody mapped here.
    let secret_author = if signing.is_some() {
        caller
    } else {
        secret_author
    };
    if !refused_members(
        &mut tx,
        &workspace,
        &mapped,
        std::slice::from_ref(&secret_author),
    )
    .await
    .map_err(errors::database_unavailable)?
    .is_empty()
    {
        return Err(errors::conflict(ErrorCode::ConnectorSecretRequired));
    }
    let added: Vec<Link> = links
        .iter()
        .filter(|link| {
            !saved_links.iter().any(|saved| {
                saved.kind == link.kind && saved.id == link.id && saved.remote == link.remote
            })
        })
        .cloned()
        .collect();
    if link_views(&mut tx, &workspace, provider, &added)
        .await?
        .iter()
        .any(|link| link.title.is_none())
    {
        return Err(errors::invalid());
    }

    let seal = |field: &str, plain: Option<String>, kept: Option<Vec<u8>>| match plain {
        Some(plain) => encryption_secret()
            .ok_or_else(|| errors::conflict(ErrorCode::EncryptionNotConfigured))?
            .seal_for(
                Purpose::ConnectorSetting,
                &aad(&workspace, provider, field),
                plain.as_bytes(),
            )
            .map(Some)
            .map_err(|_| errors::conflict(ErrorCode::EncryptionNotConfigured)),
        None => Ok(kept),
    };
    let sealed_token = seal("token", token, kept_token)?;
    let sealed_secret = seal("secret", signing, kept_secret)?;

    // A pair that is no longer linked forgets what it last agreed on, so linking the record or
    // the remote ID again starts from a fresh comparison.
    sqlx::query(
        "DELETE FROM task_sync_links s WHERE s.workspace_id = $1 AND s.provider = $2
            AND NOT EXISTS (
                SELECT 1 FROM unnest($3::text[], $4::text[], $5::bigint[]) AS l(remote, kind, id)
                 WHERE l.remote = s.remote_id AND l.kind = s.record_kind AND l.id = s.record_id)",
    )
    .bind(&workspace)
    .bind(provider)
    .bind(links.iter().map(|l| l.remote.as_str()).collect::<Vec<_>>())
    .bind(links.iter().map(|l| l.kind.as_str()).collect::<Vec<_>>())
    .bind(links.iter().map(|l| l.id).collect::<Vec<_>>())
    .execute(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;
    sqlx::query(
        "INSERT INTO task_sync_settings(workspace_id, provider, sealed_token, sealed_secret,
                open_state, done_state, team, users, links, updated_by_member_id,
                saved_by_administrator, signing_set_by_member_id, signing_set_by_administrator)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)
         ON CONFLICT (workspace_id, provider) DO UPDATE SET
            sealed_token = $3, sealed_secret = $4, open_state = $5, done_state = $6, team = $7,
            users = $8, links = $9, updated_by_member_id = $10,
            saved_by_administrator = $11, signing_set_by_member_id = $12,
            signing_set_by_administrator = $13, updated_at = statement_timestamp()",
    )
    .bind(&workspace)
    .bind(provider)
    .bind(sealed_token)
    .bind(sealed_secret)
    .bind(open_state)
    .bind(done_state)
    .bind(team)
    .bind(Stored(&users))
    .bind(Stored(&links))
    .bind(&member.member_id)
    .bind(member.has_administrator_preset())
    .bind(secret_author.member_id)
    .bind(secret_author.administrator)
    .execute(&mut *tx)
    .await
    .map_err(errors::database_input)?;
    access::event(
        &mut tx,
        &workspace,
        &member.member_id,
        "connector_settings_saved",
        None,
    )
    .await
    .map_err(errors::database_unavailable)?;
    let settings = view(&mut tx, &state, member).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    super::refresh(&state).await;
    Ok(Json(settings))
}

#[utoipa::path(
    delete,
    path = "/api/task-sync-settings/{provider}",
    operation_id = "removeTaskSyncSettings",
    params(("provider" = String, Path, description = "linear, asana or slack")),
    responses(
        (status = 200, description = "Removed; the provider's deliveries are refused from now on", body = Settings),
        (status = 401, description = "A session is required", body = ApiError),
        (status = 403, description = "Administrator access or request origin was refused", body = ApiError),
        (status = 404, description = "No such provider, or unavailable on this server", body = ApiError),
        (status = 409, description = "The server's file sets task sync, or this server cannot change it", body = ApiError)
    )
)]
pub(crate) async fn remove(
    State(state): State<AppState>,
    Path(provider_name): Path<String>,
    headers: HeaderMap,
) -> Result<Json<Settings>, AppError> {
    state.access.require_single_workspace()?;
    state.access.require_origin(&headers)?;
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let provider = provider(&provider_name)?;
    require_changeable(&state)?;
    let removed =
        sqlx::query("DELETE FROM task_sync_settings WHERE workspace_id = $1 AND provider = $2")
            .bind(&member.workspace_id)
            .bind(provider)
            .execute(&mut *tx)
            .await
            .map_err(errors::database_unavailable)?
            .rows_affected();
    if removed > 0 {
        sqlx::query("DELETE FROM task_sync_links WHERE workspace_id = $1 AND provider = $2")
            .bind(&member.workspace_id)
            .bind(provider)
            .execute(&mut *tx)
            .await
            .map_err(errors::database_unavailable)?;
        access::event(
            &mut tx,
            &member.workspace_id,
            &member.member_id,
            "connector_settings_saved",
            None,
        )
        .await
        .map_err(errors::database_unavailable)?;
    }
    let settings = view(&mut tx, &state, member).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    if removed > 0 {
        super::refresh(&state).await;
    }
    Ok(Json(settings))
}
