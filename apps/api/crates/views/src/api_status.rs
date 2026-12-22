//! The workspace's status as an API token with the read-status scope reads it, for a dashboard:
//! how many checks have each result and when the latest was checked. It names no check and
//! carries no evidence.

use axum::{Json, extract::State, http::HeaderMap};
use serde::Serialize;
use utoipa::ToSchema;

use crate::{ApiError, AppError, AppState, api_tokens, checks, errors};

/// Activity's record of a status read.
const STATUS_READ: &str = "api_token_status_read";

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct WorkspaceStatus {
    /// The workspace's current checks by their result.
    checks: checks::CheckTotals,
}

#[utoipa::path(
    get, path = "/api/v1/status", operation_id = "getWorkspaceStatus",
    responses(
        (status = 200, description = "How many of the token's workspace's current checks (the latest run of each rule on each target, without a pass that is over 8 days old or whose source is disconnected, and every self-reported check) have each result, and when the latest was checked. Recorded in Activity under the token's name", body = WorkspaceStatus),
        (status = 404, description = "Token routes are unavailable in public demo mode", body = ApiError),
        (status = 500, description = "Status could not be read", body = ApiError)
    )
)]
pub async fn read(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<WorkspaceStatus>, AppError> {
    let (mut tx, token) = api_tokens::guard(&state, &headers).await?;
    let checks = checks::workspace_totals(&mut tx, &token.workspace_id)
        .await
        .map_err(errors::database_unavailable)?;
    api_tokens::event(&mut tx, &token, STATUS_READ)
        .await
        .map_err(errors::database_unavailable)?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(WorkspaceStatus { checks }))
}
