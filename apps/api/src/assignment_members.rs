use axum::{
    Json,
    extract::{Query, State, rejection::QueryRejection},
    http::{HeaderMap, StatusCode},
};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use crate::{
    ApiError, ApiFailure, AppState,
    access::{self, Member, Role},
    api_error, valid_id,
};

const PAGE_SIZE: usize = 30;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct MemberQuery {
    workspace_id: String,
    member_id: String,
    role: Role,
    prefix: Option<String>,
    after: Option<String>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct MemberPage {
    access: Member,
    member_ids: Vec<String>,
    #[schema(required = true)]
    next_after: Option<String>,
}

#[utoipa::path(
    get, path = "/api/workspace/members", operation_id = "listAssignmentMembers",
    params(
        ("workspaceId" = String, Query, description = "Active operator workspace"),
        ("memberId" = String, Query, description = "Active operator member ID"),
        ("role" = Role, Query, description = "Role to include in the assignment picker"),
        ("prefix" = Option<String>, Query, description = "Literal member ID prefix, up to 64 characters"),
        ("after" = Option<String>, Query, description = "Copy nextAfter from the preceding page using the same role and prefix")
    ),
    responses(
        (status = 200, description = "Up to 30 member IDs from the active operator workspace, in ascending order", body = MemberPage),
        (status = 400, description = "Invalid role, prefix or cursor", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Operator session binding changed", body = ApiError),
        (status = 404, description = "Member lookup unavailable in this scope", body = ApiError),
        (status = 500, description = "Members could not be read", body = ApiError)
    )
)]
pub(crate) async fn list(
    State(state): State<AppState>,
    headers: HeaderMap,
    query: Result<Query<MemberQuery>, QueryRejection>,
) -> Result<Json<MemberPage>, ApiFailure> {
    state.access.require_private_mode()?;
    let mut tx = state.pool.begin().await.map_err(access::unavailable)?;
    let access = access::member(&mut tx, &state.access, &headers)
        .await?
        .ok_or_else(|| api_error(StatusCode::UNAUTHORIZED, "sign_in_required"))?;
    let not_found = || api_error(StatusCode::NOT_FOUND, "not_found");
    if access.role != Role::Operator || access.workspace_id == access::DEMO_WORKSPACE {
        return Err(not_found());
    }
    let invalid = || api_error(StatusCode::BAD_REQUEST, "invalid_request");
    let Query(query) = query.map_err(|_| invalid())?;
    if query.workspace_id != access.workspace_id {
        return Err(not_found());
    }
    if query.member_id != access.member_id {
        return Err(api_error(StatusCode::FORBIDDEN, "session_binding_mismatch"));
    }
    let prefix = query.prefix.as_deref().unwrap_or_default();
    if (!prefix.is_empty() && !valid_id(prefix))
        || query.after.as_deref().is_some_and(|id| !valid_id(id))
    {
        return Err(invalid());
    }
    let mut member_ids = sqlx::query_scalar(
        "SELECT member_id FROM workspace_members
         WHERE workspace_id = $1 AND role = $2
           AND ($3::text IS NULL OR member_id > $3) AND starts_with(member_id, $4)
         ORDER BY member_id LIMIT $5",
    )
    .bind(&access.workspace_id)
    .bind(query.role)
    .bind(query.after)
    .bind(prefix)
    .bind((PAGE_SIZE + 1) as i64)
    .fetch_all(&mut *tx)
    .await
    .map_err(access::unavailable)?;
    let next_after = if member_ids.len() > PAGE_SIZE {
        member_ids.truncate(PAGE_SIZE);
        member_ids.last().cloned()
    } else {
        None
    };
    tx.commit().await.map_err(access::unavailable)?;
    Ok(Json(MemberPage {
        access,
        member_ids,
        next_after,
    }))
}

#[cfg(test)]
mod tests;
