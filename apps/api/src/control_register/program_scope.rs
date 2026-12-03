use axum::{
    Json,
    extract::{
        Query, State,
        rejection::{JsonRejection, QueryRejection},
    },
    http::{HeaderMap, StatusCode},
};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sqlx::{FromRow, PgConnection};
use utoipa::ToSchema;

use super::{ControlQuery, PAGE_SIZE, invalid, not_found, operator, positive_id, text};
use crate::{
    ApiError, ApiFailure, AppState,
    access::{self, Member},
    api_error, valid_id,
};

const FIELDS: &str = "id::text AS id, kind, name, description, created_at, created_by_member_id";

#[derive(Clone, Copy, Deserialize, PartialEq, Serialize, sqlx::Type, ToSchema)]
#[serde(rename_all = "snake_case")]
#[sqlx(type_name = "program_scope_kind", rename_all = "snake_case")]
pub(super) enum ScopeKind {
    System,
    Entity,
    Environment,
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct CreateScopeEntry {
    workspace_id: String,
    member_id: String,
    #[schema(min_length = 1, max_length = 64, pattern = "^[a-z0-9_-]+$")]
    request_id: String,
    kind: ScopeKind,
    #[schema(min_length = 1, max_length = 120)]
    name: String,
    #[schema(min_length = 1, max_length = 1000)]
    description: String,
}

impl CreateScopeEntry {
    fn normalize(&mut self, member: &Member) -> Result<(), ApiFailure> {
        if self.workspace_id != member.workspace_id {
            return Err(not_found());
        }
        if self.member_id != member.member_id {
            return Err(api_error(StatusCode::FORBIDDEN, "session_binding_mismatch"));
        }
        if !valid_id(&self.request_id) {
            return Err(invalid());
        }
        self.name = text(&self.name, 120)?;
        self.description = text(&self.description, 1000)?;
        Ok(())
    }
}

#[derive(FromRow, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(super) struct ScopeEntry {
    id: String,
    kind: ScopeKind,
    name: String,
    description: String,
    created_at: DateTime<Utc>,
    created_by_member_id: String,
}

#[derive(Serialize, ToSchema)]
pub(crate) struct ScopeEntryResponse {
    access: Member,
    entry: ScopeEntry,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ScopeEntryPage {
    access: Member,
    entries: Vec<ScopeEntry>,
    #[schema(required = true)]
    next_before: Option<String>,
}

#[utoipa::path(
    get, path = "/api/program/scope", operation_id = "listProgramScope",
    params(("before" = Option<String>, Query, description = "Use nextBefore from the preceding page")),
    responses(
        (status = 200, description = "Up to 30 scope entries in the active operator workspace, newest first", body = ScopeEntryPage),
        (status = 400, description = "Invalid page cursor", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 404, description = "Program scope unavailable for this role", body = ApiError),
        (status = 500, description = "Program scope could not be read", body = ApiError)
    )
)]
pub(crate) async fn list(
    State(state): State<AppState>,
    headers: HeaderMap,
    query: Result<Query<ControlQuery>, QueryRejection>,
) -> Result<Json<ScopeEntryPage>, ApiFailure> {
    let (mut tx, member) = operator(&state, &headers, false).await?;
    let Query(query) = query.map_err(|_| invalid())?;
    let before = query.before.as_deref().map(positive_id).transpose()?;
    let mut entries = sqlx::query_as::<_, ScopeEntry>(&format!(
        "SELECT {FIELDS} FROM program_scope_entries
         WHERE workspace_id=$1 AND ($2::bigint IS NULL OR program_scope_entries.id < $2)
         ORDER BY program_scope_entries.id DESC LIMIT $3"
    ))
    .bind(&member.workspace_id)
    .bind(before)
    .bind((PAGE_SIZE + 1) as i64)
    .fetch_all(&mut *tx)
    .await
    .map_err(access::unavailable)?;
    let next_before = if entries.len() > PAGE_SIZE {
        entries.truncate(PAGE_SIZE);
        entries.last().map(|entry| entry.id.clone())
    } else {
        None
    };
    tx.commit().await.map_err(access::unavailable)?;
    Ok(Json(ScopeEntryPage {
        access: member,
        entries,
        next_before,
    }))
}

#[utoipa::path(
    post, path = "/api/program/scope", operation_id = "createProgramScopeEntry",
    request_body = CreateScopeEntry,
    responses(
        (status = 200, description = "The original entry for an identical request by this operator", body = ScopeEntryResponse),
        (status = 201, description = "Scope entry recorded", body = ScopeEntryResponse),
        (status = 400, description = "Invalid scope entry or request ID", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Origin or session binding refused", body = ApiError),
        (status = 404, description = "Program scope unavailable in this scope", body = ApiError),
        (status = 409, description = "Request ID already used for different entry contents", body = ApiError),
        (status = 500, description = "The scope entry could not be stored", body = ApiError)
    )
)]
pub(crate) async fn create(
    State(state): State<AppState>,
    headers: HeaderMap,
    payload: Result<Json<CreateScopeEntry>, JsonRejection>,
) -> Result<(StatusCode, Json<ScopeEntryResponse>), ApiFailure> {
    let (mut tx, member) = operator(&state, &headers, true).await?;
    let Json(mut input) = payload.map_err(|_| invalid())?;
    input.normalize(&member)?;
    let created = sqlx::query_as::<_, ScopeEntry>(&format!(
        "INSERT INTO program_scope_entries (workspace_id,kind,name,description,created_by_member_id,request_id)
         VALUES ($1,$2,$3,$4,$5,$6)
         ON CONFLICT (workspace_id,created_by_member_id,request_id) DO NOTHING RETURNING {FIELDS}"
    ))
    .bind(&member.workspace_id)
    .bind(input.kind)
    .bind(&input.name)
    .bind(&input.description)
    .bind(&member.member_id)
    .bind(&input.request_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(access::unavailable)?;

    let (status, entry) = if let Some(entry) = created {
        (StatusCode::CREATED, entry)
    } else {
        let entry = sqlx::query_as::<_, ScopeEntry>(&format!(
            "SELECT {FIELDS} FROM program_scope_entries
             WHERE workspace_id=$1 AND created_by_member_id=$2 AND request_id=$3"
        ))
        .bind(&member.workspace_id)
        .bind(&member.member_id)
        .bind(&input.request_id)
        .fetch_one(&mut *tx)
        .await
        .map_err(access::unavailable)?;
        if entry.kind != input.kind
            || entry.name != input.name
            || entry.description != input.description
        {
            return Err(api_error(StatusCode::CONFLICT, "request_id_reused"));
        }
        (StatusCode::OK, entry)
    };
    tx.commit().await.map_err(access::unavailable)?;
    Ok((
        status,
        Json(ScopeEntryResponse {
            access: member,
            entry,
        }),
    ))
}

pub(super) async fn lock_entry(
    connection: &mut PgConnection,
    member: &Member,
    id: i64,
) -> Result<(), ApiFailure> {
    sqlx::query_scalar::<_, bool>(
        "SELECT true FROM program_scope_entries WHERE workspace_id=$1 AND id=$2 FOR SHARE",
    )
    .bind(&member.workspace_id)
    .bind(id)
    .fetch_optional(connection)
    .await
    .map_err(access::unavailable)?
    .ok_or_else(not_found)?;
    Ok(())
}
