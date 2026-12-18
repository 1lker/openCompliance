//! How long a session of the workspace lasts: the time without use after which it ends, and the
//! longest it lasts however much it is used. Administrators choose both; without a choice the
//! database's defaults apply (`session_idle_minutes` and `session_max_minutes`). Every change is
//! recorded in Activity and applies to open sessions at once.

use axum::{
    Json,
    extract::{State, rejection::JsonRejection},
    http::HeaderMap,
};
use serde::{Deserialize, Serialize};
use sqlx::PgConnection;
use utoipa::ToSchema;

use crate::{
    ApiError, AppError, AppState, access,
    errors::{self, database_unavailable},
};

/// The kind of the Activity event a change records.
pub const CHANGED: &str = "session_settings_changed";

/// The shortest idle limit and the shortest and longest lifetime the database accepts.
const MIN_IDLE_MINUTES: i32 = 15;
const MIN_MAX_MINUTES: i32 = 60;
const LONGEST_MINUTES: i32 = 30 * 24 * 60;

#[derive(Debug, Deserialize, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SessionSettings {
    /// A session ends after this many minutes without use (15 to 43,200).
    idle_minutes: i32,
    /// A session ends this many minutes after sign-in at the latest (60 to 43,200, and no
    /// shorter than the idle limit).
    max_minutes: i32,
}

impl SessionSettings {
    fn valid(&self) -> bool {
        (MIN_IDLE_MINUTES..=LONGEST_MINUTES).contains(&self.idle_minutes)
            && (MIN_MAX_MINUTES..=LONGEST_MINUTES).contains(&self.max_minutes)
            && self.idle_minutes <= self.max_minutes
    }
}

async fn read(connection: &mut PgConnection, workspace: &str) -> Result<SessionSettings, AppError> {
    let (idle_minutes, max_minutes) =
        sqlx::query_as("SELECT session_idle_minutes($1), session_max_minutes($1)")
            .bind(workspace)
            .fetch_one(connection)
            .await
            .map_err(database_unavailable)?;
    Ok(SessionSettings {
        idle_minutes,
        max_minutes,
    })
}

#[utoipa::path(
    get,
    path = "/api/workspace/session-settings",
    operation_id = "readSessionSettings",
    responses(
        (status = 200, description = "How long a session of the workspace lasts", body = SessionSettings),
        (status = 500, description = "The settings could not be read", body = ApiError)
    )
)]
pub async fn show(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<SessionSettings>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let settings = read(&mut tx, &member.workspace_id).await?;
    tx.commit().await.map_err(database_unavailable)?;
    Ok(Json(settings))
}

#[utoipa::path(
    put,
    path = "/api/workspace/session-settings",
    operation_id = "changeSessionSettings",
    request_body = SessionSettings,
    responses(
        (status = 200, description = "The saved settings; open sessions follow them at once", body = SessionSettings),
        (status = 400, description = "A limit is out of range, or the idle limit is longer than the longest session", body = ApiError),
        (status = 500, description = "The settings could not be saved", body = ApiError)
    )
)]
pub async fn change(
    State(state): State<AppState>,
    headers: HeaderMap,
    payload: Result<Json<SessionSettings>, JsonRejection>,
) -> Result<Json<SessionSettings>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Json(input) = payload.map_err(|_| errors::invalid())?;
    if !input.valid() {
        return Err(errors::invalid());
    }
    if read(&mut tx, &member.workspace_id).await? != input {
        sqlx::query(
            "INSERT INTO workspace_session_settings
                 (workspace_id, idle_minutes, max_minutes, changed_by_member_id)
             VALUES ($1, $2, $3, $4)
             ON CONFLICT (workspace_id) DO UPDATE SET
                 idle_minutes = EXCLUDED.idle_minutes, max_minutes = EXCLUDED.max_minutes,
                 changed_by_member_id = EXCLUDED.changed_by_member_id,
                 changed_at = statement_timestamp()",
        )
        .bind(&member.workspace_id)
        .bind(input.idle_minutes)
        .bind(input.max_minutes)
        .bind(&member.member_id)
        .execute(&mut *tx)
        .await
        .map_err(database_unavailable)?;
        // The administrator who saves is there, so a shorter idle limit does not end the session
        // it was saved from. Every other open session takes the new limits now; a session only
        // grows again when its browser next reports its reader.
        if let Some(digest) = state.access.session_digest(&headers) {
            sqlx::query(
                "UPDATE sessions SET last_active_at = statement_timestamp() WHERE digest = $1",
            )
            .bind(digest.as_slice())
            .execute(&mut *tx)
            .await
            .map_err(database_unavailable)?;
        }
        sqlx::query(
            "UPDATE sessions SET expires_at =
                 LEAST(expires_at, session_expiry(workspace_id, started_at, last_active_at))
             WHERE workspace_id = $1",
        )
        .bind(&member.workspace_id)
        .execute(&mut *tx)
        .await
        .map_err(database_unavailable)?;
        access::event(
            &mut tx,
            &member.workspace_id,
            &member.member_id,
            CHANGED,
            None,
        )
        .await
        .map_err(database_unavailable)?;
    }
    let saved = read(&mut tx, &member.workspace_id).await?;
    tx.commit().await.map_err(database_unavailable)?;
    Ok(Json(saved))
}
