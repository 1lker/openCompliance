use axum::{
    Json,
    extract::{
        Path, Query, State,
        rejection::{JsonRejection, QueryRejection},
    },
    http::{HeaderMap, StatusCode},
};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sqlx::{FromRow, PgConnection};
use utoipa::ToSchema;

use super::{ScopeEntryResponse, bind_session, definition, lock_for_update, register_entry};
use crate::{
    ApiError, AppError, AppState, ErrorCode,
    access::Member,
    control_register::{ControlQuery, PAGE_SIZE, invalid, positive_id},
    errors,
    people::{PersonRef, person_sql},
};

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ReviseScopeEntry {
    expected_revision: i32,
    workspace_id: String,
    member_id: String,
    #[schema(min_length = 1, max_length = 64, pattern = "^[a-z0-9_-]+$")]
    request_id: String,
    #[schema(min_length = 1, max_length = 120)]
    name: String,
    #[schema(min_length = 1, max_length = 1000)]
    description: String,
}

#[derive(FromRow, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ScopeEntryRevision {
    revision: i32,
    name: String,
    description: String,
    revised_at: DateTime<Utc>,
    revised_by_member_id: String,
    #[sqlx(json)]
    revised_by: PersonRef,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ScopeEntryRevisionPage {
    access: Member,
    revisions: Vec<ScopeEntryRevision>,
    #[schema(required = true)]
    next_before: Option<String>,
}

#[utoipa::path(
    get, path = "/api/program/scope/{id}/revisions", operation_id = "listProgramScopeEntryRevisions",
    params(
        ("id" = String, Path, description = "Scope entry ID"),
        ("before" = Option<String>, Query, description = "Use nextBefore from the preceding history page")
    ),
    responses(
        (status = 200, description = "Up to 30 immutable name and description revisions, newest first", body = ScopeEntryRevisionPage),
        (status = 400, description = "Invalid entry ID or revision cursor", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 404, description = "Scope entry unavailable in this scope", body = ApiError),
        (status = 500, description = "Scope entry revisions could not be read", body = ApiError)
    )
)]
pub async fn list(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    query: Result<Query<ControlQuery>, QueryRejection>,
) -> Result<Json<ScopeEntryRevisionPage>, AppError> {
    let (mut tx, member) = crate::access::guard(&state, &headers).await?;
    let id = positive_id(&id)?;
    let Query(query) = query.map_err(|_| invalid())?;
    let before = query
        .before
        .as_deref()
        .map(|value| i32::try_from(positive_id(value)?).map_err(|_| invalid()))
        .transpose()?;
    register_entry(&mut tx, &member, id).await?;
    let mut revisions = sqlx::query_as::<_, ScopeEntryRevision>(concat!(
        "SELECT revision, name, description, revised_at, revised_by_member_id, ",
        person_sql!("snapshot.workspace_id", "snapshot.revised_by_member_id"),
        " AS revised_by
         FROM program_scope_entry_snapshots snapshot
         WHERE workspace_id=$1 AND scope_entry_id=$2 AND ($3::integer IS NULL OR revision < $3)
         ORDER BY revision DESC LIMIT $4"
    ))
    .bind(&member.workspace_id)
    .bind(id)
    .bind(before)
    .bind((PAGE_SIZE + 1) as i64)
    .fetch_all(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;
    let next_before = if revisions.len() > PAGE_SIZE {
        revisions.truncate(PAGE_SIZE);
        revisions
            .last()
            .map(|revision| revision.revision.to_string())
    } else {
        None
    };
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(ScopeEntryRevisionPage {
        access: member,
        revisions,
        next_before,
    }))
}

#[derive(FromRow)]
struct SavedRevision {
    revision: i32,
    name: String,
    description: String,
}

#[utoipa::path(
    post, path = "/api/program/scope/{id}/revisions", operation_id = "appendProgramScopeEntryRevision",
    params(("id" = String, Path, description = "Scope entry ID")), request_body = ReviseScopeEntry,
    responses(
        (status = 200, description = "The original revision for an identical request by this operator", body = ScopeEntryResponse),
        (status = 201, description = "New name and description recorded as a revision", body = ScopeEntryResponse),
        (status = 400, description = "Invalid revision, name, description or request ID", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Origin or session binding refused", body = ApiError),
        (status = 404, description = "Scope entry unavailable in this scope", body = ApiError),
        (status = 409, description = "Expected revision is stale or request ID belongs to a different revision", body = ApiError),
        (status = 500, description = "The revision could not be recorded", body = ApiError)
    )
)]
pub async fn append(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<ReviseScopeEntry>, JsonRejection>,
) -> Result<(StatusCode, Json<ScopeEntryResponse>), AppError> {
    let (mut tx, member) = crate::access::guard(&state, &headers).await?;
    let id = positive_id(&id)?;
    let Json(input) = payload.map_err(|_| invalid())?;
    bind_session(
        &member,
        &input.workspace_id,
        &input.member_id,
        &input.request_id,
    )?;
    if input.expected_revision < 1 {
        return Err(invalid());
    }
    let (name, description) = definition(&input.name, &input.description)?;
    lock_for_update(&mut tx, &member, id).await?;
    let saved = sqlx::query_as::<_, SavedRevision>(
        "SELECT revision, name, description FROM program_scope_entry_revisions
         WHERE workspace_id=$1 AND scope_entry_id=$2 AND revised_by_member_id=$3 AND request_id=$4",
    )
    .bind(&member.workspace_id)
    .bind(id)
    .bind(&member.member_id)
    .bind(&input.request_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;
    let status = if let Some(saved) = saved {
        if saved.revision - 1 != input.expected_revision
            || saved.name != name
            || saved.description != description
        {
            return Err(errors::conflict(ErrorCode::RequestIdReused));
        }
        StatusCode::OK
    } else {
        let current = current_revision(&mut tx, &member, id).await?;
        if current != input.expected_revision {
            return Err(errors::conflict(ErrorCode::RevisionChanged));
        }
        let revision = current
            .checked_add(1)
            .ok_or_else(|| errors::conflict(ErrorCode::RevisionLimitReached))?;
        sqlx::query(
            "INSERT INTO program_scope_entry_revisions
                 (workspace_id,scope_entry_id,revision,name,description,revised_by_member_id,request_id)
             VALUES ($1,$2,$3,$4,$5,$6,$7)",
        )
        .bind(&member.workspace_id)
        .bind(id)
        .bind(revision)
        .bind(&name)
        .bind(&description)
        .bind(&member.member_id)
        .bind(&input.request_id)
        .execute(&mut *tx)
        .await
        .map_err(errors::database_input)?;
        crate::program_activity::scope_entry(&mut tx, &member, "scope_entry_revised", id).await?;
        StatusCode::CREATED
    };
    let entry = register_entry(&mut tx, &member, id).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok((
        status,
        Json(ScopeEntryResponse {
            access: member,
            entry,
        }),
    ))
}

async fn current_revision(
    connection: &mut PgConnection,
    member: &Member,
    id: i64,
) -> Result<i32, AppError> {
    sqlx::query_scalar::<_, i32>(
        "SELECT COALESCE(max(revision), 1) FROM program_scope_entry_revisions
         WHERE workspace_id=$1 AND scope_entry_id=$2",
    )
    .bind(&member.workspace_id)
    .bind(id)
    .fetch_one(connection)
    .await
    .map_err(errors::database_unavailable)
}
