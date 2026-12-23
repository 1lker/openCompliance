//! The workspace's display name (IAN-268). A workspace administrator sets it, and the session
//! carries it with the signed-in member's own name, so the account row names the workspace and
//! never prints its ID.

use axum::{
    Json,
    extract::{State, rejection::JsonRejection},
    http::HeaderMap,
};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use crate::{
    ApiError, AppError, AppState,
    access::{self, Member},
    errors, limits, validation,
};

/// The activity event a change of the workspace's name records.
pub(crate) const EVENT_NAME_CHANGED: &str = "workspace_name_changed";

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RenameWorkspace {
    /// What people call the workspace: one line of 1 to 160 characters, surrounding spaces dropped.
    #[schema(min_length = 1, max_length = 160)]
    display_name: String,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct WorkspaceName {
    access: Member,
    /// The name saved, as stored.
    display_name: String,
}

#[utoipa::path(
    put, path = "/api/workspace/name", operation_id = "renameWorkspace",
    request_body = RenameWorkspace,
    responses(
        (status = 200, description = "The workspace's name saved. Saving the name it already has changes nothing and records no activity.", body = WorkspaceName),
        (status = 400, description = "The name is empty, longer than 160 characters or on more than one line", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Only workspace administrators rename the workspace, or the request origin or session binding is wrong", body = ApiError),
        (status = 404, description = "Unavailable in this mode", body = ApiError),
        (status = 500, description = "The name could not be saved", body = ApiError)
    )
)]
pub async fn rename(
    State(state): State<AppState>,
    headers: HeaderMap,
    payload: Result<Json<RenameWorkspace>, JsonRejection>,
) -> Result<Json<WorkspaceName>, AppError> {
    let (mut tx, mut member) = access::guard_locking_workspace(&state, &headers).await?;
    let Json(input) = payload.map_err(|_| errors::invalid())?;
    let display_name = validation::single_line_text(&input.display_name, limits::TITLE_MAX)
        .ok_or_else(errors::invalid)?;
    // The names before and after stay with the event, so a change can be traced later.
    sqlx::query(
        "WITH previous AS (
             SELECT id, display_name FROM workspaces WHERE id = $1 AND display_name IS DISTINCT FROM $2
             FOR NO KEY UPDATE
         ), renamed AS (
             UPDATE workspaces SET display_name = $2 FROM previous WHERE workspaces.id = previous.id
         )
         INSERT INTO access_events (workspace_id, member_id, kind, workspace_name_change)
         SELECT id, $3, $4, jsonb_build_object('previous', display_name, 'new', $2::text) FROM previous",
    )
    .bind(&member.workspace_id)
    .bind(&display_name)
    .bind(&member.member_id)
    .bind(EVENT_NAME_CHANGED)
    .execute(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    member.workspace_name = Some(display_name.clone());
    Ok(Json(WorkspaceName {
        access: member,
        display_name,
    }))
}
