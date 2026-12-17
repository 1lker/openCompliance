//! A member's own display name. Setup asks the first administrator for it, and an administrator
//! names the people they add, but a member an operator created on the host (`issue-access`) has
//! no profile, so the app showed them as "Name not set" with no way to change it. Any member
//! sets their own name here; nobody sets another member's. A member the identity provider
//! provisions (SCIM) keeps the name the provider sends. A change is recorded in Activity, and the
//! event keeps the name before and after.

use axum::{
    Json,
    extract::{State, rejection::JsonRejection},
    http::HeaderMap,
};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use crate::{
    ApiError, AppError, AppState, ErrorCode,
    access::{self, Member},
    errors, limits, validation,
};

/// The activity event a change of a member's own name records.
pub(crate) const EVENT_NAME_CHANGED: &str = "member_name_changed";

/// Whether the identity provider provisions the member (SCIM), which then owns their name.
pub async fn managed_by_directory(
    connection: &mut sqlx::PgConnection,
    workspace: &str,
    member: &str,
) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM scim_users WHERE workspace_id = $1 AND member_id = $2)",
    )
    .bind(workspace)
    .bind(member)
    .fetch_one(connection)
    .await
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SetMyName {
    /// What people call the member: one line of 1 to 160 characters, surrounding spaces dropped.
    #[schema(min_length = 1, max_length = 160)]
    display_name: String,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct MyName {
    access: Member,
    /// The name saved, as stored.
    display_name: String,
}

#[utoipa::path(
    put, path = "/api/me/name", operation_id = "setMyName",
    request_body = SetMyName,
    responses(
        (status = 200, description = "The signed-in member's own display name saved. The member's contact email and every other member's name stay as they are. Saving the name they already have changes nothing and records no activity.", body = MyName),
        (status = 400, description = "The name is empty, longer than 160 characters, on more than one line, or holds a bidirectional control, zero-width or separator character", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "The request origin or session binding is wrong", body = ApiError),
        (status = 404, description = "Unavailable in this mode", body = ApiError),
        (status = 409, description = "`name_managed_by_directory`: the identity provider provisions this member and sets their name", body = ApiError),
        (status = 500, description = "The name could not be saved", body = ApiError)
    )
)]
pub async fn set_mine(
    State(state): State<AppState>,
    headers: HeaderMap,
    payload: Result<Json<SetMyName>, JsonRejection>,
) -> Result<Json<MyName>, AppError> {
    // Lock the workspace before the profile row, as membership administration does.
    let (mut tx, mut member) = access::guard_locking_workspace(&state, &headers).await?;
    let Json(input) = payload.map_err(|_| errors::invalid())?;
    let display_name = validation::person_name(&input.display_name, limits::TITLE_MAX)
        .ok_or_else(errors::invalid)?;
    if managed_by_directory(&mut tx, &member.workspace_id, &member.member_id)
        .await
        .map_err(errors::database_unavailable)?
    {
        return Err(errors::conflict(ErrorCode::NameManagedByDirectory));
    }
    // No profile row and a profile with no name both mean there was no name before.
    let previous = sqlx::query_scalar::<_, Option<String>>(
        "SELECT display_name FROM workspace_member_profiles
          WHERE workspace_id = $1 AND member_id = $2 FOR UPDATE",
    )
    .bind(&member.workspace_id)
    .bind(&member.member_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?
    .flatten();
    // The session's own member only: the request names nobody, so it cannot name someone else.
    let changed = sqlx::query(
        "INSERT INTO workspace_member_profiles
             (workspace_id, member_id, display_name, created_by_member_id, created_at)
         VALUES ($1, $2, $3, $2, statement_timestamp())
         ON CONFLICT (workspace_id, member_id) DO UPDATE SET display_name = EXCLUDED.display_name
         WHERE workspace_member_profiles.display_name IS DISTINCT FROM EXCLUDED.display_name",
    )
    .bind(&member.workspace_id)
    .bind(&member.member_id)
    .bind(&display_name)
    .execute(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?
    .rows_affected()
        > 0;
    if changed {
        // The names before and after stay with the event, so a change can be traced later.
        sqlx::query(
            "INSERT INTO access_events (workspace_id, member_id, kind, member_name_change)
             VALUES ($1, $2, $3, jsonb_build_object('previous', $4::text, 'new', $5::text))",
        )
        .bind(&member.workspace_id)
        .bind(&member.member_id)
        .bind(EVENT_NAME_CHANGED)
        .bind(&previous)
        .bind(&display_name)
        .execute(&mut *tx)
        .await
        .map_err(errors::database_unavailable)?;
    }
    tx.commit().await.map_err(errors::database_unavailable)?;
    member.display_name = Some(display_name.clone());
    Ok(Json(MyName {
        access: member,
        display_name,
    }))
}
